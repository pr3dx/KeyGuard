import re
from dataclasses import dataclass

@dataclass
class KeyPattern:
    id: str
    name: str
    service: str
    regex: str
    severity: str
    revoke_url: str
    description: str

KEY_PATTERNS = [
     KeyPattern(
        id="aws_access_key",
        name="AWS Access Key ID",
        service="Amazon Web Services",
        regex=r"\bAKIA[0-9A-Z]{16}\b",
        severity="critical",
        revoke_url="https://console.aws.amazon.com/iam/home#/security_credentials",
        description="AWS IAM Access Key — grants programmatic access to AWS services.",
    ),
    KeyPattern(
        id="github_pat",
        name="GitHub Personal Access Token",
        service="GitHub",
        regex=r"ghp_[0-9a-zA-Z]{36}",
        severity="high",
        revoke_url="https://github.com/settings/tokens",
        description="GitHub PAT — can read/write repositories depending on scopes.",
    ),
    KeyPattern(
        id="openai_key",
        name="OpenAI API Key",
        service="OpenAI",
        regex=r"sk-proj-[a-zA-Z0-9\-_]{50,}",
        severity="high",
        revoke_url="https://platform.openai.com/api-keys",
        description="OpenAI API key — access to GPT, DALL-E, and Embeddings.",
    ),
    KeyPattern(
        id="stripe_live",
        name="Stripe Live Secret Key",
        service="Stripe",
        regex=r"sk_live_[0-9a-zA-Z]{24,}",
        severity="critical",
        revoke_url="https://dashboard.stripe.com/apikeys",
        description="Stripe live key — full access to real payment data.",
    ),
    KeyPattern(
        id="stripe_test",
        name="Stripe Test Secret Key",
        service="Stripe",
        regex=r"sk_test_[0-9a-zA-Z]{24,}",
        severity="medium",
        revoke_url="https://dashboard.stripe.com/test/apikeys",
        description="Stripe test key — access to test mode data only.",
    ),
    KeyPattern(
        id="google_api",
        name="Google API Key",
        service="Google Cloud",
        regex=r"AIza[0-9A-Za-z\-_]{35}",
        severity="high",
        revoke_url="https://console.cloud.google.com/apis/credentials",
        description="Google API key — may grant access to Maps, Firebase, GCP services.",
    ),
    KeyPattern(
        id="slack_bot",
        name="Slack Bot Token",
        service="Slack",
        regex=r"xoxb-[0-9A-Za-z\-]{40,}",
        severity="high",
        revoke_url="https://api.slack.com/apps",
        description="Slack bot token — can read/write messages in your workspace.",
    ),
    KeyPattern(
        id="anthropic_key",
        name="Anthropic API Key",
        service="Anthropic",
        regex=r"sk-ant-[a-zA-Z0-9\-]{32,}",
        severity="high",
        revoke_url="https://console.anthropic.com/settings/keys",
        description="Anthropic Claude API key.",
    ),
    KeyPattern(
        id="sendgrid_key",
        name="SendGrid API Key",
        service="SendGrid",
        regex=r"SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}",
        severity="high",
        revoke_url="https://app.sendgrid.com/settings/api_keys",
        description="SendGrid key — can send emails and access contact lists.",
    ),
    KeyPattern(
        id="jwt_token",
        name="JSON Web Token",
        service="Various",
        regex=r"eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_.+/=]{10,}",
        severity="medium",
        revoke_url="",
        description="JWT — may contain sensitive session or auth data.",
    ),
]

SENSITIVE_VAR_NAMES = [
    "secret", "password", "passwd", "pwd", "token", "api_key",
    "apikey", "access_key", "private_key", "auth_key", "auth_token",
    "credentials", "passphrase", "client_secret", "signing_key",
]

def compile_patterns():
    compiled = []
    for pattern in KEY_PATTERNS:
        try:
            compiled.append((pattern, re.compile(pattern.regex, re.IGNORECASE)))
        except re.error:
            pass
    return compiled

COMPILED_PATTERNS = compile_patterns()