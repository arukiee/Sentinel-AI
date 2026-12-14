"""Local analyst guidance retrieved by the indicators found in a submission."""

GUIDANCE = {
    "Urgency": "Check unexpected deadlines or account threats through a known channel.",
    "Sensitive request": "Verify requests for passwords, codes, or account details with the service directly.",
    "Payment request": "Confirm changes to payment instructions using an established contact.",
    "HTTP URL": "An HTTP address offers no transport encryption. Verify the destination independently.",
    "IP address URL": "An IP address in a URL can obscure the service identity. Verify the destination independently.",
    "URL user information": "Read the host after the @ separator. Text before it is URL user information.",
}
