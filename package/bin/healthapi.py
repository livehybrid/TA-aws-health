import boto3
import datetime
import json
import logging
from botocore.config import Config
from botocore.exceptions import EndpointConnectionError
from botocore.exceptions import ClientError
import os
from aws_endpoint import endpoint_url
from aws_proxy import ProxySettingsError, botocore_proxies, describe as describe_proxy
from botocore_socks import enable_socks

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s %(levelname)s %(message)s',
                    filename=os.path.join(os.environ.get('SPLUNK_HOME'), 'var', 'log', 'splunk','ta_aws_health.log'),
                    filemode='a')
def default_json(o):
    if isinstance(o, (datetime.date, datetime.datetime)):
        return o.isoformat()

class healthapi():

    def authenticate(self, region="us-east-1",client_type="health") -> boto3.client:

        # Keyed by the endpoint's scheme, as botocore looks it up. This used to
        # be keyed by the proxy type ({"http": ...}), which botocore never
        # consults for an https endpoint, so every real AWS call went direct.
        # Fails closed: unreadable settings, or a proxy that is enabled but
        # incomplete or invalid, stop the run before any client exists. Only
        # Enable explicitly off goes direct. The helper reads Configuration >
        # Proxy with solnlib's get_proxy_dict (aws_proxy.read_proxy_settings).
        try:
            proxies = botocore_proxies(self.helper.proxy_settings())
        except ProxySettingsError as e:
            logging.error("input=%s %s", self.helper.get_arg('name'), e)
            raise
        if proxies:
            logging.info("Calling AWS through proxy %s", describe_proxy(proxies))

        custom_config = Config(
            region_name = region,
            proxies = proxies
        )

        aws_access_key_id = self.helper.get_arg('aws_access_key') or None
        aws_secret_access_key = self.helper.get_arg('aws_secret_key') or None
        role_arn = (self.helper.get_arg('role_arn') or '').strip()
        ssl_verify = False if self.helper.get_global_setting("verify_ssl") == "0" else None
        # Optional override (local/ta_aws_health_endpoints.conf); None = real AWS.
        service_endpoint = endpoint_url(client_type)
        sts_endpoint = endpoint_url("sts")
        if service_endpoint:
            logging.info("Using %s endpoint_url=%s", client_type, service_endpoint)

        # Base credentials: the input's access keys when both are set, else
        # boto3's default chain (environment, shared config, instance profile).
        if aws_access_key_id and aws_secret_access_key:
            credentials = {
                "aws_access_key_id": aws_access_key_id,
                "aws_secret_access_key": aws_secret_access_key,
            }
        else:
            if aws_access_key_id or aws_secret_access_key:
                logging.warning("Only one of aws_access_key/aws_secret_key is set; "
                                "using the default credential chain")
            credentials = {}

        if role_arn:
            # Assume the role through STS with the base credentials, then sign
            # every Health call with the temporary ones. A failure is raised,
            # never swallowed: falling back to the base credentials would
            # collect as a different principal.
            sts_client = boto3.client(
                'sts',
                region_name=region,
                config=custom_config,
                verify=ssl_verify,
                endpoint_url=sts_endpoint,
                **credentials
            )
            enable_socks(sts_client)
            try:
                sts_response = sts_client.assume_role(
                    RoleArn=role_arn,
                    RoleSessionName="splunk",
                    DurationSeconds=900
                )
            except Exception as e:
                logging.critical("Could not assume role_arn=%s: %s", role_arn, e)
                raise RuntimeError("Could not assume role_arn={}: {}".format(role_arn, e)) from e
            sts_credentials = sts_response['Credentials']
            credentials = {
                "aws_access_key_id": sts_credentials['AccessKeyId'],
                "aws_secret_access_key": sts_credentials['SecretAccessKey'],
                "aws_session_token": sts_credentials['SessionToken'],
            }
            logging.info("Assumed role_arn=%s", role_arn)

        client = boto3.client(
            client_type,
            region_name=region,
            config=custom_config,
            verify=ssl_verify,
            endpoint_url=service_endpoint,
            **credentials
        )
        # botocore cannot use a SOCKS proxy by itself; this lets the client do
        # so (no-op for http/https proxies). It raises rather than go direct.
        enable_socks(client)
        return client


    def __init__(self, helper):
        self.helper = helper
        self.client = self.authenticate()
        logging.info("Starting AWS Health API Collector")


    def get_org_events(self, filter):
        events = []
        org_event_paginator = self.client.get_paginator('describe_events_for_organization')
        org_event_page_iterator = org_event_paginator.paginate(filter=filter)
        for response in org_event_page_iterator:
            events.extend(response.get('events', []))
        return events

    def describe_event_details(self, event_arn):
        response = self.client.describe_event_details(
            eventArns=[event_arn],
        )
        return response



    def describe_org_event_details(self, event_arn, affected_org_accounts):
        if len(affected_org_accounts) >= 1:
            affected_account_ids = affected_org_accounts[0]
            response = self.client.describe_event_details_for_organization(
                organizationEventDetailFilters=[
                    {
                        'awsAccountId': affected_account_ids,
                        'eventArn': event_arn
                    }
                ]
            )
            return response
        else:
            response = self.describe_event_details(event_arn)
            return response

    # organization view affected accounts
    def get_health_org_accounts(self, event):
        affected_org_accounts = []
        event_accounts_paginator = self.client.get_paginator('describe_affected_accounts_for_organization')
        event_accounts_page_iterator = event_accounts_paginator.paginate(
            eventArn=event['arn']
        )
        for event_accounts_page in event_accounts_page_iterator:
            json_event_accounts = json.dumps(event_accounts_page, default=default_json)
            parsed_event_accounts = json.loads(json_event_accounts)
            affected_org_accounts = affected_org_accounts + (parsed_event_accounts['affectedAccounts'])
        return affected_org_accounts


    # organization view affected entities (aka resources)
    def get_health_org_entities(self, event, affected_org_accounts):
        if len(affected_org_accounts) >= 1:
            affected_org_accounts = affected_org_accounts[0]
            event_entities_paginator = self.client.get_paginator('describe_affected_entities_for_organization')
            event_entities_page_iterator = event_entities_paginator.paginate(
                organizationEntityFilters=[
                    {
                        'awsAccountId': affected_org_accounts,
                        'eventArn': event['arn']
                    }
                ]
            )
            affected_org_entities = []
            for event_entities_page in event_entities_page_iterator:
                json_event_entities = json.dumps(event_entities_page, default=default_json)
                parsed_event_entities = json.loads(json_event_entities)
                for entity in parsed_event_entities['entities']:
                    affected_org_entities.append(entity['entityValue'])
            return affected_org_entities
        else:
            affected_entities = ""
            return affected_entities
