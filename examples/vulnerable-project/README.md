# Intentionally insecure static fixture

These isolated snippets illustrate findings for scanner regression tests. Inspect them as text. The Python function is never called. The TLS and SSH fragments are illustrative local files. The two public certificates were created for this fixture with ephemeral in-memory keys. The bundle contains a synthetic RSA CA and an EC leaf signed by that CA. It carries no deployment trust.
