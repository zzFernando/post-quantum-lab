# Post-quantum readiness assessment

Use a local test server or an endpoint you have explicit authority to test. The TLS command performs at most three sequential handshakes, at the default policy and with each of X25519 and X25519MLKEM768 constrained to TLS 1.3. It verifies the certificate and endpoint identity, and reports hybrid compatibility only when the requested group is explicitly confirmed. Connection errors and unsupported output remain unconfirmed. The JSON output omits endpoint names, certificate subjects, PEM data and transport logs.

```sh
PYTHONPATH=src uv run --locked python -m pqlab.readiness tls localhost --port 8443 --cafile lab-ca.pem
PYTHONPATH=src uv run --locked python -m pqlab.readiness inventory inventory.json
```

For an explicitly authorized non-loopback endpoint, pass `--authorize-endpoint hostname:port` with the exact normalized destination. The flag records operator scope, not ownership or permission. The inventory file is a JSON array of records with `use`, `family`, and `retention` fields. Allowed use values are `key_establishment`, `signature`, `symmetric`, and `unknown`. Families are `classical`, `hybrid`, `post_quantum`, `symmetric`, and `unknown`. Retention is `short`, `long`, or `unknown` under the organization's own data policy.

Prioritize long-lived confidentiality protected by classical or unknown key establishment. Track certificate chains and signature migration separately. Test clients, ingress controllers, service meshes, egress gateways, CI/CD signing, and key stores as separate boundaries. Document interoperability, certificate rotation, failure and rollback behavior before enabling new defaults. The tool issues no infrastructure changes.

For AWS, inspect the deployed listener policy, client compatibility, and each backend TLS hop separately. For Application Load Balancers, connection logs expose the requested protocol observation and key exchange fields described by AWS. AWS-managed client SDKs, KMS transport, certificates, service-to-service TLS and load-balancer traffic can have distinct policy controls. Confirm service and region behavior against deployed configurations before acting. [AWS Application Load Balancer security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)

Treat report priorities as triage. A successful hybrid negotiation describes the inspected hop and says nothing about other hops, authentication, stored data, or the infrastructure as a whole.
