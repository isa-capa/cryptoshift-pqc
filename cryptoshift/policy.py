"""Explicit inventory policy. This does not discover or scan live infrastructure."""
RULES = {
    'ssh_user': ('ed25519', 'Enroll and verify new user key before retiring RSA; emergency: revoke now.'),
    'ssh_host': ('ed25519', 'Distribute authenticated host fingerprints before disabling RSA host keys.'),
    'tls_version': ('tls1.3', 'Require TLS 1.3 after compatibility testing; disable early data if inappropriate.'),
    'tls_leaf': ('ecdsa', 'Reissue ECDSA certificate with a fresh key and verify client support.'),
    'tls_chain': ('ecc-only', 'Inspect every issuer public key and certificate signature, including trust anchor key.'),
    'key_exchange': ('x25519mlkem768', 'Require supported hybrid exchange; verify actual negotiation.'),
    'email_encryption': ('approved-non-rsa', 'Review end-to-end encryption and approved alternative; do not send sensitive RSA-encrypted mail under emergency policy.'),
    'messaging': ('approved-e2ee', 'Review approved E2EE channel (e.g. Signal), identity verification and endpoints.'),
    'secret_transport': ('rotated', 'Rotate exposed secrets and revoke sessions; old captures cannot be made secret again.'),
    'jwt': ('eddsa', 'Pin algorithm and trusted issuer keys; revoke legacy tokens in emergency.'),
    'software_signing': ('ml-dsa-65', 'Plan independently trusted update-signing root transition and compatibility validation.'),
}


def audit(inventory):
    if not isinstance(inventory, dict):
        raise ValueError('inventory must be an object')
    result = []
    for control, (target, action) in RULES.items():
        observed = inventory.get(control)
        status = 'unknown' if observed is None else ('declared-match' if observed == target else 'review')
        result.append({'control': control, 'observed': observed, 'target': target,
                       'status': status, 'action': action})
    return {'mode': 'declared inventory only; not attestation', 'findings': result,
            'unknown_fields': sorted(set(inventory) - set(RULES))}
