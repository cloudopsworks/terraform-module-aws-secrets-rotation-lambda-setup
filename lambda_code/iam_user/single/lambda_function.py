##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
"""Secrets Manager rotation Lambda for IAM user access keys.

The secret holds one access key of one IAM user, in the JSON format written by
terraform-module-aws-iam-user-groups:

    {
        "user_name":         <optional: must match the user in the secret name>,
        "access_key_id":     <access key ID, or null/"" for a bootstrap secret>,
        "access_key_secret": <secret access key, or null/"">,
        "ses_smtp_password": <SES SMTP password derived from the secret access key>,
        "pgp":               "no"
    }

IAM allows two access keys per user, which gives a natural alternating scheme:

    createSecret  - if the user holds two keys, deletes one that a version of this secret
                    recorded (never AWSCURRENT, never a key issued elsewhere), creates a new
                    key and stores it as AWSPENDING. A bootstrap secret (no access_key_id)
                    creates the first key.
    setSecret     - nothing to do: IAM keys are active as soon as they are created.
    testSecret    - calls sts:GetCallerIdentity with the new key (retrying while IAM
                    propagates it) and checks it belongs to the expected user.
    finishSecret  - promotes AWSPENDING to AWSCURRENT, then applies PREVIOUS_KEY_ACTION
                    to the superseded key: deactivate (default), delete or keep.

The IAM user is taken from the secret name (.../iam-user/<user_name>), never from the
secret value, so write access to a value cannot redirect the Lambda to another user.
The Lambda never logs key material.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time

import boto3

logger = logging.getLogger()
try:
    logger.setLevel(os.environ.get('LOG_LEVEL', 'INFO').upper())
except ValueError:
    logger.setLevel(logging.INFO)

PREVIOUS_KEY_ACTIONS = ('deactivate', 'delete', 'keep')
# Secrets are named .../iam-user/<user_name>; the name, not the value, selects the IAM user.
SECRET_NAME_MARKER = 'iam-user'
REDACTED = '***REDACTED***'
MAX_LOGGED_LENGTH = 512

# AWS secret access keys are 40 base64-ish characters; mask anything of that shape.
_SECRET_KEY_RE = re.compile(r'(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])')
_KEY_VALUE_CREDENTIAL_RE = re.compile(
    r'(?i)(?<!:)(password|secret|token|access_key_secret|ses_smtp_password)("?\s*[=:]\s*)("[^"]*"|\'[^\']*\'|[^\s;,&"\']+)'
)
_CONTROL_CHARACTERS_RE = re.compile(r'[\x00-\x1f\x7f]')

# Error codes STS returns while a freshly created access key is still propagating.
_PROPAGATION_ERROR_CODES = ('InvalidClientTokenId', 'SignatureDoesNotMatch', 'AccessDenied', 'UnrecognizedClientException')


def scrub(value):
    """Renders a value as a string that is safe to write to the log stream."""
    text = value if isinstance(value, str) else str(value)
    text = _KEY_VALUE_CREDENTIAL_RE.sub(r'\1\2' + REDACTED, text)
    text = _SECRET_KEY_RE.sub(REDACTED, text)
    text = _CONTROL_CHARACTERS_RE.sub(' ', text)
    if len(text) > MAX_LOGGED_LENGTH:
        text = text[:MAX_LOGGED_LENGTH] + '...(truncated)'
    return text


def mask_identifier(value):
    """Shortens an opaque identifier so log lines stay correlatable without publishing it."""
    text = scrub(value)
    if len(text) <= 8:
        return REDACTED
    return '%s...' % text[:8]


class RedactingFilter(logging.Filter):
    """Scrubs every log record, including those emitted by the AWS SDK."""

    def filter(self, record):
        record.msg = scrub(record.msg)
        if isinstance(record.args, dict):
            record.args = {k: scrub(v) if isinstance(v, str) else v for k, v in record.args.items()}
        elif record.args:
            record.args = tuple(scrub(a) if isinstance(a, str) else a for a in record.args)
        return True


_redacting_filter = RedactingFilter()
logger.addFilter(_redacting_filter)
for _handler in logger.handlers:
    _handler.addFilter(_redacting_filter)


def previous_key_action():
    action = os.environ.get('PREVIOUS_KEY_ACTION', 'deactivate').strip().lower()
    if action not in PREVIOUS_KEY_ACTIONS:
        raise ValueError("PREVIOUS_KEY_ACTION must be one of %s" % ', '.join(PREVIOUS_KEY_ACTIONS))
    return action


def env_int(name, default, minimum):
    try:
        return max(minimum, int(os.environ.get(name, default)))
    except ValueError:
        return default


def lambda_handler(event, context):
    """Entry point: re-raises failures without their original message so nothing sensitive is printed."""
    try:
        return rotate_secret(event, context)
    except Exception as error:
        logger.error("lambda_handler: Rotation failed with %s: %s" % (error.__class__.__name__, scrub(error)))
        raise RuntimeError("Rotation failed with %s, see the function log for details" % error.__class__.__name__) from None


def rotate_secret(event, context, clients=None):
    """Dispatches a Secrets Manager rotation step.

    Args:
        event (dict): SecretId, ClientRequestToken and Step from Secrets Manager.
        context (LambdaContext): The Lambda runtime information.
        clients (dict): Optional pre-built clients (secretsmanager, iam, sts_factory) for tests.
    """
    arn = event['SecretId']
    token = event['ClientRequestToken']
    step = event['Step']

    clients = clients or {}
    secrets = clients.get('secretsmanager') or boto3.client('secretsmanager', endpoint_url=os.environ.get('SECRETS_MANAGER_ENDPOINT'))
    iam = clients.get('iam') or boto3.client('iam')
    sts_factory = clients.get('sts_factory') or default_sts_factory
    action = previous_key_action()

    metadata = secrets.describe_secret(SecretId=arn)
    if 'RotationEnabled' in metadata and not metadata['RotationEnabled']:
        raise ValueError("Secret %s is not enabled for rotation" % scrub(arn))
    # The IAM user comes from the secret name, never from the secret value: whoever can write
    # a value must not be able to choose whose keys the Lambda issues or revokes.
    user_name = user_name_from_secret_name(metadata.get('Name', ''), arn)
    versions = metadata['VersionIdsToStages']
    if token not in versions:
        raise ValueError("Secret version %s has no stage for rotation of secret %s." % (mask_identifier(token), scrub(arn)))
    if 'AWSCURRENT' in versions[token]:
        # finishSecret retries land here after promotion; make sure the previous key is handled.
        if step == 'finishSecret':
            apply_previous_key_action(secrets, iam, arn, user_name, None, action)
        logger.info("Secret version %s already set as AWSCURRENT for secret %s." % (mask_identifier(token), scrub(arn)))
        return
    if 'AWSPENDING' not in versions[token]:
        raise ValueError("Secret version %s not set as AWSPENDING for rotation of secret %s." % (mask_identifier(token), scrub(arn)))

    if step == 'createSecret':
        create_secret(secrets, iam, arn, token, user_name)
    elif step == 'setSecret':
        logger.info("setSecret: IAM access keys are active on creation; nothing to set for %s." % scrub(arn))
    elif step == 'testSecret':
        test_secret(secrets, sts_factory, arn, token, user_name)
    elif step == 'finishSecret':
        finish_secret(secrets, iam, arn, token, user_name, action)
    else:
        raise ValueError("Invalid step parameter %s for secret %s" % (scrub(step), scrub(arn)))


def user_name_from_secret_name(secret_name, arn):
    """Returns <user> from a secret named .../iam-user/<user>, the layout of terraform-module-aws-iam-user-groups."""
    segments = secret_name.split('/')
    if len(segments) < 2 or segments[-2] != SECRET_NAME_MARKER or not segments[-1]:
        raise ValueError("Secret %s must be named .../%s/<user_name> to bind it to an IAM user" % (scrub(arn), SECRET_NAME_MARKER))
    return segments[-1]


def get_secret_dict(secrets, arn, stage, token=None):
    kwargs = {'SecretId': arn, 'VersionStage': stage}
    if token:
        kwargs['VersionId'] = token
    secret = json.loads(secrets.get_secret_value(**kwargs)['SecretString'])
    if not isinstance(secret, dict):
        raise ValueError("Secret %s is not a JSON object" % scrub(arn))
    return secret


def key_id(secret):
    return (secret.get('access_key_id') or '').strip() or None


def check_declared_user(secret, user_name, arn):
    declared = (secret.get('user_name') or '').strip()
    if declared and declared != user_name:
        raise ValueError("Secret %s declares user %s but is bound by name to user %s" % (scrub(arn), scrub(declared), scrub(user_name)))


def owned_key_ids(secrets, arn):
    """Access key IDs recorded in any version of this secret, deprecated ones included.

    Only these keys were issued through this secret, so only these may be deleted to free a slot.
    """
    owned = set()
    kwargs = {'SecretId': arn, 'IncludeDeprecated': True}
    while True:
        page = secrets.list_secret_version_ids(**kwargs)
        for version in page.get('Versions', []):
            try:
                value = json.loads(secrets.get_secret_value(SecretId=arn, VersionId=version['VersionId'])['SecretString'])
            except Exception as error:
                # Fails closed (the key is treated as not owned), but leave a trace for the operator.
                logger.warning("createSecret: Could not read version %s of %s (%s); its key is not treated as owned." % (
                    mask_identifier(version['VersionId']), scrub(arn), error.__class__.__name__))
                continue
            if isinstance(value, dict) and key_id(value):
                owned.add(key_id(value))
        if not page.get('NextToken'):
            return owned
        kwargs['NextToken'] = page['NextToken']


def create_secret(secrets, iam, arn, token, user_name):
    """Creates a new access key and stores it as AWSPENDING."""
    current = get_secret_dict(secrets, arn, 'AWSCURRENT')
    check_declared_user(current, user_name, arn)
    try:
        get_secret_dict(secrets, arn, 'AWSPENDING', token)
        logger.info("createSecret: Pending version %s already exists for %s." % (mask_identifier(token), scrub(arn)))
        return
    except secrets.exceptions.ResourceNotFoundException:
        pass

    keys = iam.list_access_keys(UserName=user_name)['AccessKeyMetadata']
    if len(keys) >= 2:
        free_key_slot(iam, user_name, keys, key_id(current), owned_key_ids(secrets, arn), arn)

    new_key = iam.create_access_key(UserName=user_name)['AccessKey']
    pending = dict(current)
    pending.update({
        'user_name': user_name,
        'access_key_id': new_key['AccessKeyId'],
        'access_key_secret': new_key['SecretAccessKey'],
        'ses_smtp_password': ses_smtp_password(new_key['SecretAccessKey'], os.environ.get('AWS_REGION', 'us-east-1')),
        'pgp': 'no',
    })
    try:
        secrets.put_secret_value(SecretId=arn, ClientRequestToken=token, SecretString=json.dumps(pending), VersionStages=['AWSPENDING'])
    except Exception:
        # The write may have landed despite the error (e.g. a read timeout). Delete the key only when it
        # did not, so an orphan never occupies the second slot and a stored key is never revoked.
        try:
            get_secret_dict(secrets, arn, 'AWSPENDING', token)
            stored = True
        except Exception:
            stored = False
        if not stored:
            try:
                iam.delete_access_key(UserName=user_name, AccessKeyId=new_key['AccessKeyId'])
            except Exception as cleanup_error:
                logger.error("createSecret: Could not delete orphaned key %s: %s" % (mask_identifier(new_key['AccessKeyId']), scrub(cleanup_error)))
        raise
    logger.info("createSecret: Created key %s for user %s and stored it as AWSPENDING of %s." % (
        mask_identifier(new_key['AccessKeyId']), scrub(user_name), scrub(arn)))


def free_key_slot(iam, user_name, keys, current_key_id, owned, arn):
    """Deletes one key so a new one can be created, refusing to touch keys this secret does not own.

    A key may be deleted only when it is not the AWSCURRENT key and some version of this secret
    recorded it. Inactive keys are preferred, then the oldest.
    """
    deletable = [key for key in keys if key['AccessKeyId'] != current_key_id and key['AccessKeyId'] in owned]
    if not deletable:
        raise ValueError(
            "User %s already has two access keys and none of them was issued through secret %s; "
            "delete the key that is not in the secret before rotating." % (scrub(user_name), scrub(arn)))
    victim = sorted(deletable, key=lambda key: (key.get('Status') != 'Inactive', str(key.get('CreateDate', ''))))[0]
    iam.delete_access_key(UserName=user_name, AccessKeyId=victim['AccessKeyId'])
    logger.info("createSecret: Deleted superseded key %s of user %s." % (mask_identifier(victim['AccessKeyId']), scrub(user_name)))


def default_sts_factory(access_key_id, secret_access_key):
    region = os.environ.get('AWS_REGION', 'us-east-1')
    return boto3.client('sts', region_name=region, endpoint_url='https://sts.%s.amazonaws.com' % region,
                        aws_access_key_id=access_key_id, aws_secret_access_key=secret_access_key)


def test_secret(secrets, sts_factory, arn, token, user_name):
    """Proves the pending key authenticates as the expected user, waiting for IAM propagation."""
    pending = get_secret_dict(secrets, arn, 'AWSPENDING', token)
    check_declared_user(pending, user_name, arn)
    if not pending.get('access_key_id') or not pending.get('access_key_secret'):
        raise ValueError("Pending secret of %s is missing access_key_id or access_key_secret" % scrub(arn))

    attempts = env_int('TEST_MAX_ATTEMPTS', 10, 1)
    delay = env_int('TEST_DELAY_SECONDS', 5, 0)
    sts = sts_factory(pending['access_key_id'], pending['access_key_secret'])
    for attempt in range(1, attempts + 1):
        try:
            identity = sts.get_caller_identity()
            break
        except Exception as error:
            code = getattr(error, 'response', {}).get('Error', {}).get('Code', '')
            if code not in _PROPAGATION_ERROR_CODES or attempt == attempts:
                raise
            logger.info("testSecret: Key not yet usable (%s), attempt %d/%d." % (scrub(code), attempt, attempts))
            time.sleep(delay)

    principal = identity.get('Arn', '')
    if not principal.split(':', 5)[-1].startswith('user') or not principal.endswith('/' + user_name):
        raise ValueError("Pending key of %s authenticates as %s, not as user %s" % (scrub(arn), scrub(principal), scrub(user_name)))
    logger.info("testSecret: Pending key of %s authenticates as user %s." % (scrub(arn), scrub(user_name)))


def finish_secret(secrets, iam, arn, token, user_name, action):
    """Promotes AWSPENDING to AWSCURRENT and applies PREVIOUS_KEY_ACTION to the superseded key."""
    metadata = secrets.describe_secret(SecretId=arn)
    current_version = next((version for version, stages in metadata['VersionIdsToStages'].items() if 'AWSCURRENT' in stages), None)
    previous_key_id = None
    if current_version != token:
        previous_key_id = key_id(get_secret_dict(secrets, arn, 'AWSCURRENT'))
        secrets.update_secret_version_stage(SecretId=arn, VersionStage='AWSCURRENT', MoveToVersionId=token, RemoveFromVersionId=current_version)
        logger.info("finishSecret: Moved AWSCURRENT to version %s of %s." % (mask_identifier(token), scrub(arn)))
    apply_previous_key_action(secrets, iam, arn, user_name, previous_key_id, action)


def apply_previous_key_action(secrets, iam, arn, user_name, previous_key_id, action):
    if action == 'keep':
        return
    current = get_secret_dict(secrets, arn, 'AWSCURRENT')
    if previous_key_id is None:
        try:
            previous_key_id = key_id(get_secret_dict(secrets, arn, 'AWSPREVIOUS'))
        except (secrets.exceptions.ResourceNotFoundException, ValueError):
            return
    if not previous_key_id or previous_key_id == key_id(current):
        return
    owned = {key['AccessKeyId']: key for key in iam.list_access_keys(UserName=user_name)['AccessKeyMetadata']}
    if previous_key_id not in owned:
        return
    if action == 'delete':
        iam.delete_access_key(UserName=user_name, AccessKeyId=previous_key_id)
        logger.info("finishSecret: Deleted previous key %s of user %s." % (mask_identifier(previous_key_id), scrub(user_name)))
    elif owned[previous_key_id].get('Status') != 'Inactive':
        iam.update_access_key(UserName=user_name, AccessKeyId=previous_key_id, Status='Inactive')
        logger.info("finishSecret: Deactivated previous key %s of user %s." % (mask_identifier(previous_key_id), scrub(user_name)))


def ses_smtp_password(secret_access_key, region):
    """Derives the SES SMTP (SigV4) password from a secret access key, as AWS documents it."""
    def sign(key, message):
        return hmac.new(key, message.encode('utf-8'), hashlib.sha256).digest()

    signature = sign(('AWS4' + secret_access_key).encode('utf-8'), '11111111')
    for part in (region, 'ses', 'aws4_request', 'SendRawEmail'):
        signature = sign(signature, part)
    return base64.b64encode(bytes([0x04]) + signature).decode('utf-8')
