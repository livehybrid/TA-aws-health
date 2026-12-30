# encoding = utf-8
"""The aws_health input (globalConfig.json inputHelperModule).

ucc-gen generates bin/aws_health.py, a splunklib modularinput Script that
calls validate_input() and stream_events() here. Up to 1.1 the input was an
Add-on Builder style splunktaucclib BaseModInput; everything an existing
install relies on is kept exactly as that wrote it:

- checkpoints: the same KV store collection (solnlib KVStoreCheckpointer
  "TA-aws-health_checkpointer"), the same keys, the same JSON encoding;
- log files: ta_aws_health_aws_health.log (the root logger, as BaseModInput
  set it up through solnlib) and ta_aws_health.log (healthapi's own);
- the input's fields as splunkd passes them, with the AWS secret key read from
  where the Inputs page stores it (solnlib CredentialManager, realm
  __REST_CREDENTIAL__#TA-aws-health#data/inputs/aws_health);
- Configuration > Logging sets the level, Configuration > Settings "Verify
  SSL?" and Configuration > Proxy apply as before. The proxy is read with
  solnlib's conf_manager.get_proxy_dict and fails closed (aws_proxy).
"""

import datetime
import json
import logging
import re

from solnlib import conf_manager, log, utils
from solnlib.credentials import CredentialManager, CredentialNotExistException
from solnlib.modular_input import checkpointer
from splunklib import modularinput as smi

from aws_proxy import ProxySettingsError, read_proxy_settings
from healthapi import healthapi


APP = "TA-aws-health"
INPUT_TYPE = "aws_health"
SETTINGS_CONF = "ta_aws_health_settings"
# Where the Inputs page (the UCC handler) keeps an input's encrypted fields:
# one credential per input, user name = the input's name, JSON password.
INPUT_REALM = "__REST_CREDENTIAL__#{}#data/inputs/{}".format(APP, INPUT_TYPE)
# BaseModInput named the checkpointer "<get_app_name()>_checkpointer".
CHECKPOINT_COLLECTION = APP + "_checkpointer"
# The value the UCC handler writes in inputs.conf in place of a secret (the
# 8-character one is what older releases wrote).
PLACEHOLDERS = ("******", "********")
LOG_LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARNING": logging.WARNING,
              "ERROR": logging.ERROR, "CRITICAL": logging.CRITICAL}

UTC = datetime.timezone.utc
# Up to 1.1 every aws_health input shared this one checkpoint key.
LEGACY_CHECKPOINT = "lastdate"


class InputSecretUnreadable(Exception):
    """The input says it has a secret key but the stored secret cannot be read."""


class HealthInput:
    """One aws_health stanza as this run sees it: its fields, its secret, the
    add-on's settings, logging and checkpoints. healthapi and collect_events
    take it as `helper`."""

    def __init__(self, stanza, item, metadata):
        self.stanza = stanza                      # aws_health://<name>
        self.name = stanza.split("://", 1)[-1]
        self.item = dict(item)
        self.session_key = metadata["session_key"]
        self.server_uri = metadata.get("server_uri")
        self.logger = logging.getLogger()
        self._ckpt = None
        self._settings = None
        self.item["name"] = self.name

    # --- the input's fields
    def get_app_name(self):
        return APP

    def get_arg(self, name):
        if name == "aws_secret_key":
            return self.secret_key()
        return self.item.get(name)

    def get_input_stanza(self, input_stanza_name=None):
        return self.item

    def secret_key(self):
        value = self.item.get("aws_secret_key") or ""
        if value not in PLACEHOLDERS:
            return value or None  # empty, or written in clear by hand
        try:
            stored = CredentialManager(self.session_key, APP, realm=INPUT_REALM).get_password(self.name)
        except CredentialNotExistException as e:
            raise InputSecretUnreadable(
                "input={} has an AWS secret key but it cannot be read ({})".format(self.name, e)) from e
        return json.loads(stored).get("aws_secret_key") or None

    # --- add-on settings
    def _settings_conf(self):
        if self._settings is None:
            cfm = conf_manager.ConfManager(
                self.session_key, APP, realm="__REST_CREDENTIAL__#{}#configs/conf-{}".format(APP, SETTINGS_CONF))
            self._settings = cfm.get_conf(SETTINGS_CONF)
        return self._settings

    def get_global_setting(self, name):
        """A field of Configuration > Settings ([customized_settings]), as
        stored, or None when it is not set."""
        try:
            return self._settings_conf().get("customized_settings").get(name)
        except Exception as e:
            self.logger.debug("Setting %s not read (%s); using its default", name, e)
            return None

    def proxy_settings(self):
        """Configuration > Proxy; raises aws_proxy.ProxySettingsError when it cannot be read."""
        return read_proxy_settings(self.session_key, APP, SETTINGS_CONF, self.logger)

    def log_level(self):
        level = conf_manager.get_log_level(
            logger=self.logger, session_key=self.session_key, app_name=APP, conf_name=SETTINGS_CONF)
        return LOG_LEVELS.get(str(level or "").strip().upper(), logging.INFO)

    # --- logging (the root logger, as before)
    def log_debug(self, msg):
        self.logger.debug(msg)

    def log_info(self, msg):
        self.logger.info(msg)

    def log_warning(self, msg):
        self.logger.warning(msg)

    def log_error(self, msg):
        self.logger.error(msg)

    def log_critical(self, msg):
        self.logger.critical(msg)

    # --- checkpoints
    def _checkpointer(self):
        if self._ckpt is None:
            scheme = host = port = None
            if self.server_uri:
                scheme, host, port = utils.extract_http_scheme_host_port(self.server_uri)
            self._ckpt = checkpointer.KVStoreCheckpointer(
                CHECKPOINT_COLLECTION, self.session_key, APP, scheme=scheme, host=host, port=port)
        return self._ckpt

    def get_check_point(self, key):
        return self._checkpointer().get(key)

    def save_check_point(self, key, state):
        self._checkpointer().update(key, state)

    def delete_check_point(self, key):
        self._checkpointer().delete(key)

    def new_event(self, data, time=None, host=None, index=None, source=None, sourcetype=None,
                  done=True, unbroken=True):
        return smi.Event(data=data, time=time, host=host, index=index, source=source,
                         sourcetype=sourcetype, done=done, unbroken=unbroken)


_logging_ready = False


def _setup_logging():
    """The root logger to ta_aws_health_aws_health.log, as BaseModInput did."""
    global _logging_ready
    if not _logging_ready:
        log.Logs.set_context(namespace="ta_aws_health", root_logger_log_file=INPUT_TYPE)
        _logging_ready = True


def validate_input(definition: smi.ValidationDefinition):
    return


def stream_events(inputs: smi.InputDefinition, ew: smi.EventWriter):
    _setup_logging()
    for stanza, item in inputs.inputs.items():
        helper = HealthInput(stanza, item, inputs.metadata)
        helper.logger.setLevel(helper.log_level())
        try:
            collect_events(helper, ew)
        except ProxySettingsError:
            raise  # healthapi logged "input=<name> Proxy settings unusable: <reason>"
        except Exception as e:
            helper.logger.exception("input=%s run failed: %s", helper.name, e)
            raise


def date_from_string(date):
    """Checkpoint string (UTC, whole seconds) -> aware UTC datetime."""
    return datetime.datetime.strptime(date, '%Y-%m-%dT%H:%M:%S').replace(tzinfo=UTC)

def string_from_date(date):
    """Datetime -> checkpoint string in UTC.

    botocore returns timestamps in the host's local zone (tzlocal), so an aware
    value is converted to UTC first; a naive one is taken to be UTC already.
    """
    if date.tzinfo is not None:
        date = date.astimezone(UTC)
    return date.strftime('%Y-%m-%dT%H:%M:%S')

def newer_timestamp(checkpoint, timestamp):
    #2021-02-20T00:26:20.735000+00:00
    #2021-02-20T00:26:20
    """ Check if timestamp is newer """
    checkpoint = checkpoint.split('.')[0]
    timestamp = timestamp.split('.')[0]
    checkpoint_dt = datetime.datetime.strptime(checkpoint, '%Y-%m-%dT%H:%M:%S')
    timestamp_dt = datetime.datetime.strptime(timestamp, '%Y-%m-%dT%H:%M:%S')
    return bool(timestamp_dt > checkpoint_dt)

def utc_now():
    """Current time, timezone-aware UTC (whatever zone splunkd runs in)."""
    return datetime.datetime.now(UTC)

def now():
    """
    Current time in UTC
    :return: now_format
    """
    return string_from_date(utc_now())

def checkpoint_key(stanza_name):
    """Per-input checkpoint key. KV store by-id reads 404 on keys holding '/'
    (Splunk 10.6.0.5), so anything outside [A-Za-z0-9_.-] is replaced."""
    return LEGACY_CHECKPOINT + "_" + re.sub(r"[^A-Za-z0-9_.-]", "_", stanza_name)

def configured_input_names(helper):
    """Names of every aws_health input configured in this app, or None."""
    try:
        import splunk.rest as rest
        response, content = rest.simpleRequest(
            "/servicesNS/nobody/{}/data/inputs/aws_health".format(helper.get_app_name()),
            sessionKey=helper.session_key,
            getargs={"output_mode": "json", "count": 0},
        )
        if str(response["status"]) != "200":
            raise RuntimeError("status {}".format(response["status"]))
        return [entry["name"] for entry in json.loads(content)["entry"]]
    except Exception as e:
        helper.log_warning("Could not list aws_health inputs ({}); keeping the legacy checkpoint".format(e))
        return None

def load_checkpoint(helper, stanza_name):
    """This input's checkpoint, adopting the shared one from 1.1 and earlier once.

    An input with no checkpoint of its own adopts the legacy shared value (so
    an upgrade neither re-ingests nor skips) and saves it under its own key.
    The legacy key is deleted once every configured aws_health input has a
    checkpoint of its own; inputs created after that start from
    start_days_ago as a new input should.
    """
    key = checkpoint_key(stanza_name)
    own = helper.get_check_point(key)
    if own:
        return own
    legacy = helper.get_check_point(LEGACY_CHECKPOINT)
    if not legacy:
        return None
    helper.log_info("Adopting the shared legacy checkpoint {}={} as {}".format(LEGACY_CHECKPOINT, legacy, key))
    helper.save_check_point(key, legacy)
    names = configured_input_names(helper)
    if names is not None and all(helper.get_check_point(checkpoint_key(n)) for n in names):
        helper.log_info("Every aws_health input has its own checkpoint; deleting {}".format(LEGACY_CHECKPOINT))
        helper.delete_check_point(LEGACY_CHECKPOINT)
    return legacy


def default_json(o):
    if isinstance(o, datetime.datetime) and o.tzinfo is not None:
        # botocore hands back tzlocal(); write UTC so the event text does not
        # depend on the zone splunkd runs in (_time is the same either way).
        return o.astimezone(UTC).isoformat()
    if isinstance(o, (datetime.date, datetime.datetime)):
        return o.isoformat()


def collect_events(helper, ew):
    stanza_name = helper.get_arg('name')
    checkpoint = checkpoint_key(stanza_name)
    aws_health_api = healthapi(helper)

    try:
        start_days_ago = helper.get_arg('start_days_ago')
    except:
        start_days_ago = 30

    event_data = helper.get_input_stanza(input_stanza_name=stanza_name)
    last_checked_date = load_checkpoint(helper, stanza_name)
    if last_checked_date:
        start_date = date_from_string(last_checked_date)
    else:
        #start based on a something
        helper.log_warning("No Checkpoint found - New install? Starting start_days_ago={}".format(start_days_ago))
        if start_days_ago == None or start_days_ago == "":
            start_days_ago = 30
        start_date = utc_now() - datetime.timedelta(days=int(start_days_ago))

    end_date = start_date + datetime.timedelta(hours=24)
    if end_date > utc_now():
        end_date = utc_now()

    helper.log_info("Starting at: {} - Ending at: {}".format(string_from_date(start_date),string_from_date(end_date)))

    filter={
        "lastUpdatedTime":{
            "to" : end_date,
            "from" : start_date
        }
    }
    new_checkpoint = string_from_date(start_date)
    event_count = 0
    for event in aws_health_api.get_org_events(filter):
        # The lastUpdatedTime filter is inclusive and the checkpoint keeps whole
        # seconds, so the newest event of the previous run comes back on every
        # run. Skip anything not newer than the checkpoint (same rule the
        # checkpoint itself is advanced by), or it is indexed again each interval.
        if last_checked_date and not newer_timestamp(last_checked_date, string_from_date(event['lastUpdatedTime'])):
            helper.log_info("Skipping already collected event arn={}".format(event.get('arn')))
            continue
        event_count += 1
        affected_org_accounts = aws_health_api.get_health_org_accounts(event)
        affected_org_entities = aws_health_api.get_health_org_entities(event, affected_org_accounts)
        event_detail = aws_health_api.describe_org_event_details(event['arn'], affected_org_accounts)
        if event_detail['successfulSet'] != []:
            #newer_timestamp
            lastupdated = string_from_date(event_detail['successfulSet'][0]['event']['lastUpdatedTime'])
            helper.log_warning("Updated: {}".format(lastupdated))
            if newer_timestamp(new_checkpoint, lastupdated):
                #This event is newer
                new_checkpoint = lastupdated
            event_detail['successfulSet'][0]['entities'] = affected_org_entities
            event = helper.new_event(json.dumps(event_detail['successfulSet'][0], default=default_json, sort_keys=True), source=stanza_name, index=event_data['index'], sourcetype=event_data['sourcetype'], done=True, unbroken=True)
        else:
            helper.log_critical("Noting Returned")
            event = helper.new_event(json.dumps(event_detail['failedSet'][0], default=default_json, sort_keys=True), source=stanza_name, index=event_data['index'], sourcetype=event_data['sourcetype'], done=True, unbroken=True)
        ew.write_event(event)
    helper.log_info("Processed num_events={}".format(event_count))

    if new_checkpoint == string_from_date(start_date):
        # No events have been found in that time period - Advance the timestamp to end_date
        new_checkpoint = string_from_date(end_date)
        helper.log_info("No events found - advancing checkpoint to end_date={}".format(new_checkpoint))
    helper.log_warning("Setting new checkpoint={}".format(new_checkpoint))
    helper.save_check_point(checkpoint, new_checkpoint)
