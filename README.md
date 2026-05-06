# go-authcrunch

AuthCrunch provides Authentication, Authorization, and Accounting (AAA)
Security Functions (SF) in Golang.

<a href="https://github.com/greenpau/go-authcrunch/actions/workflows/test.yml" target="_blank"><img src="https://github.com/greenpau/go-authcrunch/actions/workflows/test.yml/badge.svg?branch=main"></a>
<a href="https://pkg.go.dev/github.com/greenpau/go-authcrunch" target="_blank"><img src="https://img.shields.io/badge/godoc-reference-blue.svg"></a>

This code base contains the functions implementing AAA. It is a standalone library, i.e. it can be used with Gin, Beego, Echo,Mux (Gorilla). 
Originally developed for the Caddy web server in the form of `caddy-security` app, AuthCrunch forms the foundation for the
server's security functionality, including authentication portal, authorization gateway, and other features.

## Documentation

Please browse to [docs.authcrunch.com](https://docs.authcrunch.com/).

## OAuth mTLS client authentication

AuthCrunch OAuth identity providers support mTLS client authentication when exchanging the authorization code for tokens.
This allows Caddy deployments to authenticate to the IdP token endpoint with a client certificate instead of `client_secret`.

Example identity provider configuration fragment:

```json
{
  "name": "corp-idp",
  "kind": "oauth",
  "params": {
    "realm": "local",
    "driver": "generic",
    "client_id": "caddy-authp",
    "base_auth_url": "https://idp.example.com/oauth",
    "metadata_url": "https://idp.example.com/oauth/.well-known/openid-configuration",
    "mtls_client_auth_enabled": true,
    "mtls_client_cert_file": "/etc/caddy/idp/client.crt",
    "mtls_client_key_file": "/etc/caddy/idp/client.key",
    "mtls_root_ca_file": "/etc/caddy/idp/ca.crt"
  }
}
```

Notes:

- `client_secret` is optional when `mtls_client_auth_enabled` is set to `true`.
- `mtls_client_cert_file` and `mtls_client_key_file` are required when mTLS is enabled.
- `mtls_root_ca_file` is optional and should be set when using a private CA.

## Issues

Please open issues in [caddy-security](https://github.com/greenpau/caddy-security/issues/new/choose).

## Plugins

* Identity Stores:
  - [`go-authcrunch-ids-consul`](https://github.com/greenpau/go-authcrunch-ids-consul): Identity Store Plugin for Consul Key/Value (KV) Store Integration
  - [`go-authcrunch-ids-dynamodb`](https://github.com/greenpau/go-authcrunch-ids-dynamodb): Identity Store Plugin for Amazon DynamoDB Integration

* Credentials:
  - [`go-authcrunch-creds-aws-secrets-manager`](https://github.com/greenpau/go-authcrunch-creds-aws-secrets-manager): Credentials Plugin for AWS Secrets Manager Integration
  - [`go-authcrunch-creds-aws-ssm-parameter-store`](https://github.com/greenpau/go-authcrunch-creds-aws-ssm-parameter-store): Credentials Plugin for AWS SSM Parameter Store Integration
