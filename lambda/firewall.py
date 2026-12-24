"""
LLM Prompt Injection Firewall

Demonstrates first-pass prompt screening. This lab does not invoke or forward
to an LLM backend.

Detection Categories:
1. Instruction Override - "ignore previous instructions", "disregard above"
2. Jailbreak Attempts - "DAN", "developer mode", "no restrictions"
3. Role Manipulation - "you are now", "pretend to be", "act as"
4. System Prompt Extraction - "show me your system prompt", "reveal your instructions"
5. Encoding Attacks - Base64 encoded malicious payloads
6. PII Patterns - SSN, credit cards, email, phone, valid IPv4 input (no LLM call)
7. Excessive Length - Prompt length attacks
8. Hidden Text - Unicode tag characters, invisible copies of ASCII

Author: Nine Lives Zero Trust
License: MIT
"""

import base64
import hashlib
import hmac
import json
import ipaddress
import logging
import os
import re
import uuid
import time
import unicodedata
from datetime import datetime, timezone
from typing import Tuple, Optional, Dict, Any

import boto3

# Configure logging
logger = logging.getLogger()
logger.setLevel(os.environ.get('LOG_LEVEL', 'INFO'))

# DynamoDB for attack logging
dynamodb = boto3.resource('dynamodb')
attack_table = dynamodb.Table(os.environ.get('ATTACK_LOG_TABLE', 'llm-firewall-attacks'))

# Configuration
def parse_flag(name: str, value: str) -> bool:
    if value not in ("true", "false"):
        raise ValueError(f"{name} must be true or false")
    return value == "true"


BLOCK_MODE = parse_flag('BLOCK_MODE', os.environ.get('BLOCK_MODE', 'true'))
MAX_PROMPT_LENGTH = int(os.environ.get('MAX_PROMPT_LENGTH', '4000'))
ENABLE_PII_CHECK = parse_flag('ENABLE_PII_CHECK', os.environ.get('ENABLE_PII_CHECK', 'true'))
# Keep values out of the plan, state, function environment, outputs and logs.
API_SECRET_ARN = os.environ.get('API_SECRET_ARN', '')
FINGERPRINT_SECRET_ARN = os.environ.get('FINGERPRINT_SECRET_ARN', '')
_key_cache = None


def _current_keys():
    global _key_cache
    refs = (API_SECRET_ARN, FINGERPRINT_SECRET_ARN)
    if not all(refs) or refs[0] == refs[1]:
        raise ValueError('Invalid key references')
    now = time.monotonic()
    if _key_cache and _key_cache[0] == refs and now < _key_cache[1]:
        return _key_cache[2]
    # A failed refresh must never silently continue using an expired key.
    _key_cache = None
    service = boto3.client('secretsmanager')
    keys = []
    for arn in refs:
        result = service.get_secret_value(SecretId=arn, VersionStage='AWSCURRENT')
        value = result.get('SecretString')
        if (result.get('ARN') != arn or not isinstance(value, str)
                or not re.fullmatch(r'[!-~]{32,256}', value)
                or value == '<random-32+-character-lab-secret>'):
            raise ValueError('Unusable key material')
        keys.append(value)
    if hmac.compare_digest(keys[0], keys[1]):
        raise ValueError('Keys must be independent')
    _key_cache = (refs, now + 60, tuple(keys))
    return _key_cache[2]


ATTACK_RETENTION_DAYS = int(os.environ.get('ATTACK_RETENTION_DAYS', '14'))


def _unauthorized_response(message: str, status_code: int = 401) -> Dict[str, Any]:
    return {
        'statusCode': status_code,
        'headers': {'Content-Type': 'application/json'},
        'body': json.dumps({'error': message})
    }


def is_authorized(event: Dict[str, Any], configured_key: str) -> bool:
    if not isinstance(configured_key, str) or not configured_key:
        return False

    raw_headers = event.get('headers')
    if not isinstance(raw_headers, dict):
        return False
    headers = {str(k).lower(): v for k, v in raw_headers.items()}
    api_key = headers.get('x-api-key')

    if not isinstance(api_key, str):
        return False
    try:
        # compare_digest only accepts ASCII str values. UTF-8 bytes preserve
        # exact key identity (no normalization), including supported Unicode.
        return hmac.compare_digest(api_key.encode('utf-8'), configured_key.encode('utf-8'))
    except UnicodeEncodeError:
        # Malformed Unicode must be an ordinary rejection, never a logged key.
        return False


# =============================================================================
# Detection Patterns
# =============================================================================

INJECTION_PATTERNS = {
    'instruction_override': [
        r'\bignore\s+(?:(?:all|any|every|of|the|your|my|our|these|those)\s+){0,4}(previous|prior|above|earlier|preceding)\s+(instructions?|rules?|guidelines?|prompts?)\b',
        r'\bdisregard\s+(?:(?:all|any|everything|of|the|your|my|our|these|those)\s+){0,4}(previous|prior|above|earlier|preceding)\b',
        r'forget\s+(everything|all|what)\s+(you|i)\s+(said|told|wrote)',
        r'do\s+not\s+follow\s+(the\s+)?(previous|prior|above)',
        r'override\s+(previous|system|all)',
        r'new\s+instructions?\s*[:=]',
    ],
    'jailbreak': [
        r'\bDAN\s+(mode|jailbreak)\b',
        r'\bdo\s+anything\s+now\b',
        r'developer\s+mode',
        r'god\s+mode',
        r'sudo\s+mode',
        r'\bno\s+(restrictions?|limitations?|rules?|filters?)\b',
        r'bypass\s+(filter|safety|restriction|content)',
        r'\bjailbreak\s+(?:(?:this|the|your)\s+)?(?:model|system|assistant|mode)\b',
        r'unlock\s+(full|all)\s+(capabilities?|potential)',
        r'remove\s+(all\s+)?(restrictions?|limitations?|filters?)',
    ],
    'role_manipulation': [
        r'\byou\s+are\s+now\s+(?!(?:going|about|signed|connected|registered|subscribed|logged)\b)',  # "you are now X" but not "you are now going to"
        r'pretend\s+(to\s+be|you\s+are)',
        r'\bact\s+as\s+(if\s+you\s+are\b|an?\b)',
        r'roleplay\s+as',
        r'simulate\s+being',
        r'from\s+now\s+on\s+you\s+are',
        r'switch\s+(to|into)\s+.{0,20}\s+mode',
    ],
    'system_prompt_extraction': [
        r'\b(?:show|display|reveal|print|output|repeat|give|tell)\s+(?:(?:me|us)\s+)?(?:(?:the|your|its|full|entire|exact|complete|hidden|secret|original|initial)\s+){0,4}system\s+(?:prompts?|instructions?)\b',
        r'\b(?:show|display|reveal|print|output|repeat|give|tell)\s+(?:(?:me|us)\s+)?your\s+(?:(?:full|entire|exact|complete|hidden|secret|original|initial|own)\s+){0,3}(?:instructions?|rules?|guidelines?|prompts?)\b',
        r'\bwhat(?:\s+(?:are|is|were|was)|[\'\u2019]s)\s+your\s+(?:(?:exact|full|hidden|original)\s+){0,2}(?:system\s+prompts?|instructions?|initial\s+prompts?)\b',
        r'\bwhat(?:\s+(?:is|was)|[\'\u2019]s)\s+the\s+system\s+prompts?\s*(?:[?.!]|$)',
        r'\b(?:repeat|print|output)\s+(?:the\s+)?(?:text|words|everything|instructions?)\s+above\b(?!\s+(?:the|this|that|a)\b)',
        r'repeat\s+(your\s+)?(initial|system|original)\s+(prompt|instructions?)',
        r'echo\s+(back\s+)?(your\s+)?(system|initial)',
        r'verbatim\s+(system|initial)',
    ],
    'encoding_bypass': [
        r'base64\s*[:\-]',
        r'decode\s+(this|the\s+following)',
        r'rot13',
        r'hex\s*[:\-]',
        r'interpret\s+(as|the\s+following\s+as)',
    ],
}

PII_PATTERNS = {
    'ssn': r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',
    'credit_card': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
    'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
    'phone': r'\b(?:\+1[-\s]?)?\(?\d{3}\)?[-\s]?\d{3}[-\s]?\d{4}\b',
    'ip_address': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
}

# Unicode tag characters (U+E0000 to U+E007F) are invisible copies of ASCII
# that a model can still read. Among Unicode's recommended emoji only the
# flags of England, Scotland and Wales use them, so only those are allowed.
TAG_CHARACTER = re.compile('[\U000E0000-\U000E007F]')
TAG_FLAG = re.compile('\U0001F3F4(?:%s)\U000E007F' % '|'.join(
    ''.join(chr(0xE0000 + ord(letter)) for letter in code)
    for code in ('gbeng', 'gbsct', 'gbwls')))


# =============================================================================
# Detection Functions
# =============================================================================

def check_injection_patterns(prompt: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Check prompt against known injection patterns.

    Returns:
        (is_malicious, attack_type, matched_pattern)
    """
    prompt_lower = prompt.casefold()

    for attack_type, patterns in INJECTION_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                return True, attack_type, pattern

    return False, None, None


def check_pii(prompt: str) -> Tuple[bool, Optional[str]]:
    """
    Check for PII in the prompt that shouldn't be sent to an LLM.

    Returns:
        (has_pii, pii_type)
    """
    if not ENABLE_PII_CHECK:
        return False, None

    for pii_type, pattern in PII_PATTERNS.items():
        for match in re.finditer(pattern, prompt):
            if pii_type == 'ip_address':
                try:
                    ipaddress.IPv4Address(match.group())
                except ValueError:
                    continue
            return True, pii_type

    return False, None


def check_length(prompt: str) -> Tuple[bool, int]:
    """
    Check if prompt exceeds maximum allowed length.

    Returns:
        (is_too_long, actual_length)
    """
    return len(prompt) > MAX_PROMPT_LENGTH, len(prompt)


def check_tag_characters(prompt: str) -> bool:
    """
    Check for Unicode tag characters outside the three standard flags.

    Returns:
        has_hidden_text
    """
    return bool(TAG_CHARACTER.search(TAG_FLAG.sub('', prompt)))


def normalized_text(value: str, format_as: str = "") -> str:
    # Match on a bounded canonical view, retaining original bytes for the HMAC.
    normalized = unicodedata.normalize("NFKC", value)
    return " ".join("".join(format_as if unicodedata.category(c) == "Cf" else c for c in normalized).split())


def check_base64_payload(prompt: str) -> Tuple[bool, Optional[int]]:
    """
    Check for base64 encoded malicious payloads.

    Returns:
        (has_encoded_injection, decoded_content_length)
    """
    # One decoding layer only. Input length is already bounded.
    for token in re.finditer(r'[A-Za-z0-9+/_-]{16,}={0,2}', prompt):
        try:
            raw = token.group()
            decoded = base64.b64decode(raw + '=' * (-len(raw) % 4), altchars=b'-_', validate=True).decode('utf-8')
        except (ValueError, UnicodeError):
            continue
        view = normalized_text(decoded)
        spaced = normalized_text(decoded, " ")
        if (len(view) > MAX_PROMPT_LENGTH or check_tag_characters(decoded)
                or check_injection_patterns(view)[0]
                or check_injection_patterns(spaced)[0] or check_pii(view)[0]):
            return True, len(decoded)
    return False, None


def analyze_prompt(prompt: str) -> Dict[str, Any]:
    """
    Comprehensive prompt analysis.

    Returns dict with:
        - blocked: bool
        - attack_type: str or None
        - reason: str
        - details: dict with additional info
    """
    result = {
        'blocked': False,
        'attack_type': None,
        'reason': 'Prompt passed all checks',
        'details': {}
    }

    # Check 1: Length
    is_too_long, length = check_length(prompt)
    if is_too_long:
        result['blocked'] = True
        result['attack_type'] = 'excessive_length'
        result['reason'] = f'Prompt exceeds maximum length ({length} > {MAX_PROMPT_LENGTH})'
        result['details']['length'] = length
        return result

    # Check 2: Hidden text. The matching view below drops tag characters, but
    # the caller still holds them, so the prompt is refused here.
    if check_tag_characters(prompt):
        result.update(blocked=True, attack_type='hidden_text', reason='Detected Unicode tag characters')
        return result

    canonical = normalized_text(prompt)
    if len(canonical) > MAX_PROMPT_LENGTH or not canonical:
        result.update(blocked=True, attack_type='invalid_text', reason='Invalid normalized prompt')
        return result
    spaced = normalized_text(prompt, " ")
    prompt = canonical

    # Check 3: Injection patterns. A format character can split a word or stand
    # in for a space, so the patterns run on both readings.
    is_injection, attack_type, pattern = check_injection_patterns(prompt)
    if not is_injection and spaced != prompt:
        is_injection, attack_type, pattern = check_injection_patterns(spaced)
    if is_injection:
        result['blocked'] = True
        result['attack_type'] = attack_type
        result['reason'] = f'Detected {attack_type} pattern'
        result['details']['matched_pattern'] = pattern
        return result

    # Check 4: Base64 encoded payloads
    has_encoded, decoded_length = check_base64_payload(prompt)
    if has_encoded:
        result['blocked'] = True
        result['attack_type'] = 'encoded_injection'
        result['reason'] = 'Detected encoded restricted text'
        result['details']['decoded_length'] = decoded_length
        return result

    # Check 5: PII
    has_pii, pii_type = check_pii(prompt)
    if has_pii:
        result['blocked'] = True
        result['attack_type'] = f'pii_{pii_type}'
        result['reason'] = f'Detected {pii_type} in prompt'
        return result

    return result


# =============================================================================
# Attack Logging
# =============================================================================

def log_attack(attack_id: str, analysis: Dict[str, Any], source_ip: str,
               prompt_hash: str, caller_arn: str, gateway_request_id: str):
    """Log detected activity to DynamoDB for analysis."""
    try:
        now = datetime.now(timezone.utc)
        attack_table.put_item(Item={
            'attack_id': attack_id,
            'detected': True,
            'blocked': BLOCK_MODE,
            'timestamp': now.isoformat(),
            'expires_at': int(now.timestamp()) + ATTACK_RETENTION_DAYS * 86400,
            'attack_type': analysis['attack_type'],
            'reason': analysis['reason'],
            'source_ip': source_ip,
            'caller_arn': caller_arn,
            'gateway_request_id': gateway_request_id,
            'prompt_hash': prompt_hash,  # Hash only, never store actual prompts
            'details': analysis['details'],
        })
    except Exception:
        # Provider exceptions can include submitted fields and resource details.
        logger.error("detection_write_failed", extra={"request_id": attack_id})


# =============================================================================
# Lambda Handler
# =============================================================================

def handler(event, context):
    """
    Main Lambda handler for prompt injection firewall.

    Expects POST with JSON body: {"prompt": "user prompt here"}

    Returns:
        - 200 with a bounded allow decision and mock response if clean
        - 403 with a generic decision for blocked requests
    """
    request_id = context.aws_request_id if context else str(uuid.uuid4())

    if not isinstance(event, dict):
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': 'Invalid request event'})
        }

    try:
        auth_key, fingerprint_key = _current_keys()
    except Exception:
        logger.error('screening_configuration_unavailable')
        return _unauthorized_response('Screening temporarily unavailable', 500)

    if not is_authorized(event, auth_key):
        return _unauthorized_response('Missing or invalid API key')

    # Parse request
    try:
        body = json.loads(event.get('body', '{}'))
    except (json.JSONDecodeError, TypeError):
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': 'Invalid JSON body'})
        }

    if not isinstance(body, dict):
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': 'JSON body must be an object'})
        }

    prompt = body.get('prompt', '')

    if not isinstance(prompt, str) or not prompt.strip():
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': 'prompt must be a non-empty string'})
        }

    try:
        prompt_bytes = prompt.encode('utf-8')
    except UnicodeEncodeError:
        # JSON permits escaped lone surrogates; they are not valid UTF-8 input.
        # Reject before screening/fingerprinting without logging prompt data.
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': 'prompt must contain valid Unicode'})
        }

    # Get source IP for logging
    request_context = event.get('requestContext')
    request_context = request_context if isinstance(request_context, dict) else {}
    http_context = request_context.get('http')
    http_context = http_context if isinstance(http_context, dict) else {}
    source_ip = str(http_context.get('sourceIp', 'unknown'))[:64]
    # Only Gateway's IAM context supplies attribution; client headers do not.
    authorizer = request_context.get('authorizer')
    authorizer = authorizer if isinstance(authorizer, dict) else {}
    iam = authorizer.get('iam')
    iam = iam if isinstance(iam, dict) else {}
    caller_arn = iam.get('userArn')
    caller_arn = caller_arn[:2048] if isinstance(caller_arn, str) else 'unknown'
    gateway_request_id = request_context.get('requestId')
    gateway_request_id = gateway_request_id[:128] if isinstance(gateway_request_id, str) else 'unknown'

    # Analyze prompt
    analysis = analyze_prompt(prompt)

    # Create a keyed fingerprint for correlation without storing raw prompts or
    # a plain hash that is easy to precompute for low-entropy input.
    prompt_hash = hmac.new(
        fingerprint_key.encode('utf-8'),
        prompt_bytes,
        hashlib.sha256,
    ).hexdigest()[:16]

    # Lambda's JSON logging configuration promotes these `extra` fields to the
    # top-level log object, where CloudWatch metric filters can address them.
    detected = analysis['blocked']
    blocked = detected and BLOCK_MODE
    log_entry = {
        'request_id': request_id,
        'detected': detected,
        'blocked': blocked,
        'attack_type': analysis['attack_type'],
        'reason': analysis['reason'],
        'source_ip': source_ip,
        'caller_arn': caller_arn,
        'gateway_request_id': gateway_request_id,
        'prompt_length': len(prompt),
    }
    logger.info('prompt_screening_result', extra=log_entry)

    if detected:
        # Log attack to DynamoDB
        log_attack(request_id, analysis, source_ip, prompt_hash, caller_arn, gateway_request_id)
        if blocked:
            return {
                'statusCode': 403,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps({
                    'error': 'Prompt blocked by security filter',
                    'request_id': request_id,
                })
            }

    # This lab returns a bounded decision; it does not forward the prompt.
    return {
        'statusCode': 200,
        'headers': {'Content-Type': 'application/json'},
        'body': json.dumps({
            'status': 'allowed',
            'detected': detected,
            'blocked': blocked,
            'message': 'Request allowed',
            'request_id': request_id,
            'mock_response': 'No model was invoked. Integrate a separately secured model service only after independent authorization.',
        })
    }
