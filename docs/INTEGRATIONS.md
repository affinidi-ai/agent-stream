# Integrations

How Agent Stream tells other systems that something happened: a webhook for every LLM
Surface execution, a Slack message when a budget is breached, a Kafka event for every
Governance Record or audit record. Implemented in [`src/integrations/`](../src/integrations/),
with definitions stored by [`src/storage/integrations.rs`](../src/storage/integrations.rs)
and managed by [`src/storage/integration_handlers.rs`](../src/storage/integration_handlers.rs).
For the operator view, see the hosted
[notifications and alerts reference](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-stream/reference/observability/notifications-and-alerts/).

In-dashboard notifications (`/api/v1/notifications`, the bell in the dashboard) are a
separate store; a pending Fabric connection, for example, raises one there. Each route
reads and changes only the signed-in caller's own notifications, except the welcome routes.
For an access token the caller is the user the token is bound to, and the reads below need
no scope:

| Route (under `/api`) | Purpose | Permission |
| --- | --- | --- |
| `GET /v1/notifications` | List the caller's notifications | Signed in, no permission |
| `POST /v1/notifications` | Create a notification for the caller | `notifications.edit` |
| `GET /v1/notifications/{id}` | Read one | Signed in, no permission |
| `PUT /v1/notifications/{id}` | Change one's `status` (for example, mark it read); `title` and `message` cannot be changed | `notifications.edit` |
| `DELETE /v1/notifications/{id}` | Delete one | `notifications.delete` |
| `GET /v1/notifications/unread/count` | The caller's unread count | Signed in, no permission |
| `GET /v1/notifications/user-welcome-template` | The welcome notification template | Session; a scoped access token needs `notifications.view` |
| `PUT /v1/notifications/user-welcome-template` | Replace the welcome template | `notifications.edit` |
| `POST /v1/notifications/send-welcome` | Send a welcome notification with `title` and `message` to the user named by `user_id` | `notifications.edit` |

## How an event becomes a message

```mermaid
flowchart LR
    E["Event, such as<br/>pipe.executed"] --> S["Integrations the resource maps<br/>to that event type"]
    S --> A{"Active?<br/>Not audit?"}
    A --> T["Render the content template:<br/>${VARIABLE} from runtime values"]
    T --> P{Publisher}
    P --> EM[Email]
    P --> SL[Slack]
    P --> WH[Webhook]
    P --> LF[Langfuse]
    P --> ST["Stream: Kafka, Kinesis,<br/>Pulsar, Redis Streams"]
```

An event carries a set of runtime values. The resource that raised it (a surface, a gateway
record, the user list) names which integrations receive which event types. Each receiving
integration renders its own content template with those values and hands the result to the
publisher for its type ([`integration_service.rs`](../src/integrations/integration_service.rs)).

## Integration definitions

An `Integration` ([`src/storage/integrations.rs`](../src/storage/integrations.rs)):

| Field | Holds |
| --- | --- |
| `type` | The publisher: `email`, `slack`, `webhook`, `stream` or `langfuse` |
| `category` | Which events it serves, and so which runtime variables its template may use |
| `configuration` | Connection details (a JSON object) |
| `content` | The message template (a JSON object) with `${VARIABLE}` placeholders |
| `status` | `active` or `disabled`; only `active` integrations are delivered |
| `tenant_id` | Optional tenant owner |

Valid types and categories are the `integration.types` and `integration.categories` lists in
`agent-stream.json`; `GET /api/v1/integrations/config` returns them. The example
configuration ([`config/examples/agent-stream.example.json`](../config/examples/agent-stream.example.json))
defines these categories:

| Category | Serves |
| --- | --- |
| `general` | Any resource; its templates may use only the general variables |
| `pipe` | LLM Surface events |
| `gateway` | Gateway record events |
| `user` | Dashboard user events |
| `connection_point` | Connection Point invitation redemptions |
| `identity` | Identity events |
| `llm_governance` | Governance Record export |
| `llm_drift` | Drift events |
| `audit` | Governance Audit forwarding |

### Routes

| Route (under `/api`) | Purpose |
| --- | --- |
| `GET /v1/integrations` | List (`integrations.view`); `audit` integrations are left out without `audit.view` |
| `POST /v1/integrations` | Create (`integrations.edit`, plus `secrets.view` to [pair a secret with a destination](#secrets-in-integration-configuration)) |
| `GET`, `PUT`, `DELETE /v1/integrations/{id}` | Read (`integrations.view`), update (`integrations.edit`, plus `secrets.view` to pair a secret with a new destination), delete (`integrations.delete`) |
| `GET /v1/integrations/config` | The configured types and categories |
| `GET /v1/integrations/runtime-variables` | The runtime-variable catalogue |
| `POST /v1/integrations/test` | Send a test message with a supplied configuration and content (`integrations.edit`, plus `secrets.view` to pair a secret with a new destination); an optional `integration_id` names a saved integration whose stored credentials fill in the ones the request leaves out |
| `POST /v1/integrations/{id}/trigger` | Deliver `subject`, `message` and `variables` to one integration (`integrations.edit`) |
| `POST /v1/integrations/trigger-multiple` | Deliver `subject` and `message` to several integrations (`integrations.edit`) |

The `config` and `runtime-variables` catalogues hold no stored data and need no permission;
an access token with explicit scopes needs `integrations.view`.
`trigger`, `trigger-multiple`, and `test` when it loads a saved integration by
`integration_id`, additionally check the caller's tenant, token scope and, for an `audit`
integration, `audit.view`.

Create and update refuse with `400` an unknown type, category or status, a `configuration` or
`content` that is not a JSON object, and a template that uses a variable outside its
category's catalogue (a variable starting with the custom prefix is always allowed). They
also refuse with `400` an email or stream destination that is new or changed and not public
(see [Email and stream destinations](#publishers)). A secret
reference the integration may not use is `400` (`403` in the cases
[secrets in integration configuration](#secrets-in-integration-configuration) lists), an
integration outside the caller's tenant or token scope is `403`, and an appliance at its
integration limit is `403`. Definitions are cached for five minutes; saving an integration
refreshes its cache entry.

## Publishers

| Type | Sends to | `configuration` | `content` |
| --- | --- | --- | --- |
| `email` | An SMTP server | `smtp_host`, `smtp_port`, `smtp_username`, `smtp_password`, `from`, `to` (list), optional `cc`, `bcc`, `use_tls`, `use_starttls` | `subject`, `body`, `format` (`plain` or `html`; a body containing `<html` or `<body` is sent as HTML) |
| `slack` | A Slack incoming webhook | `webhook_url` | `text`, optional `channel`, `bot_name` (default `Agent Stream`), `icon_emoji` |
| `webhook` | An HTTP endpoint | `url`, `method` (`POST`, `PUT` or `PATCH`; default `POST`), optional `headers`, `signing_secret` | The JSON payload template |
| `stream` | Kafka, Amazon Kinesis, Apache Pulsar or Redis Streams | `platform` (`kafka` default, `kinesis`, `pulsar`, `redis`), `topic`, and the platform's settings below | The JSON event template |
| `langfuse` | A Langfuse project | `host` (default `https://cloud.langfuse.com`), `public_key`, `secret_key` | Not used; built from the execution |

![The Add integration form for a Slack integration in the LLM Surface category: the message text template, optional bot name, icon emoji and channel override, and the incoming webhook URL, with the template variables listed alongside](assets/diagrams/screenshot-integrations-slack-form.png)

**Slack and webhook.** The URL is resolved and refused when it points at an address the
[strict outbound policy](#strict-outbound-policy) refuses, on every `POST /v1/integrations/test` and
every delivery. The send checks every address the host resolves to again at connect time,
so a name cannot rebind to an internal address after the check, and it ignores
`HTTP_PROXY` and `HTTPS_PROXY`.

**Webhook.** Each request carries `X-Webhook-Timestamp` (Unix seconds).
With `signing_secret`, it also carries `X-Webhook-Signature-256: sha256=<hex>`, an
HMAC-SHA256 over `{timestamp}.{body}`. Values in `headers` are templates too. Without a
`content` object the payload is `{subject, message, integration_id, integration_name,
event_id, occurred_at}`; a stream event without one has the same shape. Either way the body
carries `event_id` and `occurred_at` at its top level and no top-level `timestamp` (see
[Event id and occurrence time](#event-id-and-occurrence-time)). Any status other than 2xx is
a failure.

**Stream platforms** ([`src/integrations/stream_publishers/`](../src/integrations/stream_publishers/)):

| `platform` | Settings |
| --- | --- |
| `kafka` | `brokers` (`host:port` list, comma separated, port 9092 by default); `security_protocol` (`plaintext`, `ssl`, `sasl_plaintext` or `sasl_ssl`); for a SASL protocol, `sasl_mechanism` (`PLAIN`, `SCRAM-SHA-256` or `SCRAM-SHA-512`), `sasl_username` and `sasl_password_secret_id`; see _Kafka connection_ below |
| `kinesis` | `region` (default `us-east-1`), `partition_key` (default the integration id); AWS credentials from the default chain |
| `pulsar` | `brokers` (`pulsar://host:port` or `pulsar+ssl://host:port`); with `auth_type = "token"`, `auth_token` |
| `redis` | `redis_url` (`redis://host:port`, or `valkey://`; Unix socket URLs are refused); each event is one stream entry with a single `data` field |

**Kafka connection.** A Kafka stream takes Agent Gateway's connection settings
([`stream_publishers/kafka.rs`](../src/integrations/stream_publishers/kafka.rs)).
`security_protocol` is optional. Without it the older `auth_type` decides: `sasl` with a
`sasl_username` is `sasl_plaintext`, with `PLAIN` unless `sasl_mechanism` names another, and
anything else is `plaintext`. A SASL protocol needs a `sasl_mechanism`, a `sasl_username` and
the password as a `sasl_password_secret_id` reference to the secrets store. Agent Gateway
also takes a literal password; Agent Stream refuses one at save with "Store sasl_password in
Secrets and send sasl_password_secret_id", a `${VARIABLE}` template included, since a
stream's configuration is not filled with runtime variables. An integration saved with an
inline password before this check keeps it until the password is changed. The password a
test or delivery resolves is never logged, answered or written into an error; a secret whose
value holds a NUL byte cannot be used. Amazon MSK with SASL/SCRAM is `sasl_ssl` with
`SCRAM-SHA-512`. `ssl` and `sasl_ssl` verify the brokers' certificates and host names
against the system CA store, librdkafka's default CA location. There is no setting for a
private CA and none that turns verification off: a configuration key that names a TLS or
certificate setting (one containing `ssl`, `tls`, `verif`, `insecure` or `certificate`) is
refused. A save that names an unknown `security_protocol` or `sasl_mechanism`, a TLS
setting, or a SASL protocol without one of the three is refused with `400` naming the
setting and its allowed values, never the value sent, for example "security_protocol must be
one of plaintext, ssl, sasl_plaintext or sasl_ssl". A stored configuration that fails these checks fails its tests
and deliveries, and startup logs one warning for it, naming the integration's id and name and
the reason.

**Kafka messages.** Each message is the delivery body, keyed by the integration id, with no
record header. An event's id is the body's top-level `event_id` (see
[Event id and occurrence time](#event-id-and-occurrence-time)).

**Email and stream destinations.** The SMTP server and the Redis, Kafka and Pulsar hosts
are checked against the [strict outbound policy](#strict-outbound-policy), as webhooks are: the host must be a plain
host name or IP address that resolves, and every address it resolves to must pass it. The check runs when an integration
is created, when an update changes its type or destination (`smtp_host`, `smtp_port`,
`platform`, `brokers`, `redis_url`, inline or by its `<key>_secret_id` reference, which the
check resolves as a delivery would), and again on every `POST /v1/integrations/test` and
every delivery (a trigger or an event). A host name that now resolves elsewhere, a secret
whose value changed and a destination saved before this check are refused when they send.
Each send connects to what was checked: SMTP and Redis to the checked address, Pulsar to
the service URL rebuilt from the checked host, and Kafka to the `brokers` list (at most 32
`[PROTOCOL://]host[:port]` entries) rebuilt from the checked hosts
([`destinations.rs`](../src/integrations/destinations.rs)). A Kafka broker on the
appliance's own network is allowed only when the deployment operator lists its exact
`host:port` in `AS_KAFKA_PRIVATE_BROKER_ALLOWLIST`
([`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#environment-variables)): a listed
broker may be on a private, loopback or link-local address, never a cloud metadata one. A
broker without a port matches the entry for port 9092.

Only the Kafka `brokers` list is checked. librdkafka resolves each name again when it
connects, and also connects to the brokers the cluster advertises in its metadata; neither
connection is checked. A broker, or a DNS name, that a holder of `integrations.edit` or a
third party controls can therefore steer a stream to an address the policy refuses, the
allowlist included. This is an accepted risk: the appliance can then write to a topic on an
internal Kafka that accepts unauthenticated writes, and a test delivery shows whether an
internal host and port answered. `ssl` and `sasl_ssl` limit it, since the broker's
certificate must match the advertised name. Egress rules that block private ranges for the
appliance close it.

The test answers a refused destination with `400` and a fixed message that names no
address. Any other failure to deliver the test message (the connection failed, or the
server or client rejected the message) is a single `502` answer, with the reason in the
appliance log. A malformed email address, and a missing or malformed destination, are `400`
with the reason.

A Slack or webhook URL can hold a token, and a referenced one comes from a stored secret, so
no answer repeats it. A saved, tested or referenced Slack or webhook URL that is not an
`http` or `https` URL with a host is refused with `400` and a fixed message naming only the
setting (`url`, `webhook_url` or the `<key>_secret_id` reference). When a Slack or webhook
destination answers a test or a trigger with an error status, the answer gives that status
and leaves the response body out, since a server can echo the request path; the appliance
log keeps the first 256 bytes of the body as an escaped field, at error level, with no URL.
While `secrets.reveal_values` is `false`, every refusal of a referenced URL's value on a
save or a test (not a URL, not allowed, or a host that is not public) is one `400` per key,
`<key>_secret_id does not name a destination this integration may send to`, naming no host,
reason or shape. A save that keeps a saved integration's references answers a caller without
`secrets.view` with the `403` described under [pinned destination](#secrets-in-integration-configuration)
instead. A test of a saved integration at its pinned destination needs no
`secrets.view`, so a test answers a referenced Slack, webhook or Redis URL that the strict
outbound policy refuses, or whose secret no longer holds a URL with a host, with that same
`400` unless the caller holds `secrets.view` while `secrets.reveal_values` is `true`. For a
URL the policy refuses, the appliance log records the reason at warning level under the
setting (`url`, `webhook_url` or `redis_url`); it may name the host, never the URL. A caller without
`secrets.view` gets the `403` described under [pinned destination](#secrets-in-integration-configuration)
instead when the saved reference's value is no longer a URL with a host. A trigger answers
a failed delivery, or a delivery task that failed, with `500`
`Failed to trigger integration: the appliance log has the reason` (in `trigger-multiple`, its
entry's `error` is `the appliance log has the reason`) whatever the integration references,
since a delivery can use a secret the integration referenced when it was cached, unless the
caller holds `secrets.view` while `secrets.reveal_values` is `true`, who gets the error. The appliance log records a delivery
error at error level under the integration id and type, and a failed task at error level
without them. A trigger answers an integration that is not
found, not active, of an unknown type, audit only or unreadable from storage with the reason
whatever the caller holds, since that reason describes no secret.

**Langfuse** sends each LLM Surface execution as a trace plus a generation. Every address
the host resolves to is checked at connect time against the [strict outbound policy](#strict-outbound-policy), and the call ignores
`HTTP_PROXY` and `HTTPS_PROXY`; see [`OBSERVABILITY.md`](OBSERVABILITY.md#langfuse-export).

### Strict outbound policy

A destination that a caller or prompt content chooses, or whose reply the caller sees, is
held to the strict outbound policy (`validate_webhook_url` and
`is_blocked_resolved_webhook_ip` in [`src/url_validation.rs`](../src/url_validation.rs)).
Every caller of these checks uses it, including:

- webhook, Slack and Langfuse publishers, and email and stream destinations, except a Kafka
  broker listed in `AS_KAFKA_PRIVATE_BROKER_ALLOWLIST`;
- the OTLP and metrics exporters;
- connection tests and Web Fetch;
- a new or changed LLM provider `default_base_url`, at save and then on every dial to
  that host (see [`PROVIDERS_AND_CREDENTIALS.md`](PROVIDERS_AND_CREDENTIALS.md));
- the built-in LLM catalog refresh download, unless `llm_catalog.allow_insecure_source`
  is set;
- the VC status-list fetch, the marketplace purchase proxy and mediator discovery.

It refuses a host that is, or resolves to:

- a private address: RFC 1918, shared address space (100.64.0.0/10) or IPv6 unique-local
  (fc00::/7);
- a loopback, unspecified or link-local (169.254.0.0/16, fe80::/10) address;
- a cloud metadata address;
- the benchmarking range (198.18.0.0/15), IPv4 multicast, reserved and broadcast
  (224.0.0.0/3), or IPv6 multicast (ff00::/8);
- any address under the local-use NAT64 prefix `64:ff9b:1::/48`;
- the IPv4-mapped, IPv4-compatible or well-known NAT64 (`64:ff9b::/96`) form of any of
  the above.

The well-known NAT64 form of a public address is allowed, so an IPv6-only cluster whose
DNS64 uses `64:ff9b::/96` keeps working. One that uses a local-use prefix from
`64:ff9b:1::/48` cannot reach these destinations.

### Secrets in integration configuration

The rules below live in
[`src/storage/integration_credentials.rs`](../src/storage/integration_credentials.rs).

**What counts as a credential.** A credential is any `configuration` key, matched
case-insensitively, that is `headers`, `redis_url`, `url` or `webhook_url`, or that ends in
`password`, `secret`, `secret_key`, `api_key`, `apikey`, `token`, `private_key`,
`access_key` or `credentials`. Inside `headers`, a credential header is any name that
contains `auth`, `cookie`, `cred`, `key`, `pass`, `secret`, `session` or `token`, matched
case-insensitively (so `Authorization`, `X-Authorization`, `apikey`, `X-Password` and
`X-Session-Id` count). A value made only of `${VARIABLE}` references is a template, not a
credential.

**Secret references.** A credential is stored as a reference to the secrets store:
`<key>_secret_id` next to the key it fills (for example `smtp_password_secret_id`), and
`headers_secret_id`, a map from header name to secret id, for headers. The id is the
secret's internal id or its public `secret_id`. A save checks each reference as a Surface's
are checked: the secret must exist, belong to the integration's tenant or be appliance-wide,
and fall inside a scoped token's namespace; anything else is refused with `400`. A key
must end in `_secret_id` exactly; another case is refused. Every delivery resolves the
references again for the integration's tenant, as does a test given an `integration_id`; a
test without one resolves them for the caller's token tenant, appliance-wide for a session.
Resolution fails, naming the key, when a secret is missing, deleted or no longer usable, so
a credential is never sent empty; a delivery whose secret cannot be resolved is not
retried. A save or test that keeps a saved integration's
references answers that failure only to a caller holding `secrets.view`; anyone else gets
the `403` described under pinned destination below, so a refusal does not say whether a
referenced secret is gone or why it fails (a save that succeeds still shows it resolves).
References need a configured secrets store (`503`
otherwise).

**Choosing where a secret is sent.** Create, update and test refuse with `403` unless the
caller holds `secrets.view` when the request pairs a referenced secret with a new
destination: a reference on create or on a test without `integration_id`, a reference the
saved integration does not hold, or any reference once the destination changes (see the
destination lock below). Keeping the saved references and destination needs no
`secrets.view`, so a rename stays an `integrations.edit` action. Without this, anyone who can
edit integrations could send any appliance-wide secret to a host of their choice. Sending a
secret to a chosen host reveals it, so while `secrets.reveal_values` is `false` (see
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md)) such a request is refused with
`403` for every caller, administrators included, unless every secret it references is the
URL its type delivers to: `url_secret_id` for a webhook, `webhook_url_secret_id` for Slack,
and `redis_url_secret_id` for a stream with `platform: redis`. Saved integrations keep
delivering. A referenced URL only becomes the address of the request, so it reaches no one
but that address's own host, and the save pins that host; such a request still needs
`secrets.view`. A request that also references a header, password, token or key, references a
URL key its type does not deliver to (the save would only pin and answer that URL's host and
port), sends a `Host`, `X-Forwarded-Host` or `Forwarded` header, which a shared ingress could
route to another host, or keeps a saved inline credential is refused. The refusal comes
before any reference is resolved, so it is the same whatever the secret holds. The
`secrets.view` check comes before it and before the destination lock (below), and is made on
the request before the saved credentials are merged in, so a caller without `secrets.view`
gets the same `403` whatever the saved integration holds, and cannot tell from it whether a
saved integration keeps an inline credential or signing secret. A saved integration that
still holds an inline `url`, `webhook_url` or `redis_url` (one a failed credential migration
left) counts as a new destination for any request that references a secret, since the
request does not carry the hidden URL, so even a rename of it needs `secrets.view`. A
referenced
`redis_url` that is not a `redis://` URL with a host is refused on save with one fixed
message. While values are hidden, the saved `signing_secret` never follows a referenced URL
whose value moved, since it would sign whatever the new host is sent: confirming the move on
a save, or testing the saved integration there, is refused with `403` unless the request
sends a new signing secret. Tests and deliveries at the pinned destination keep signing with
it. Both rules are stricter than a Surface's: a tenant's own token is not exempt for its
tenant's secrets, and with `reveal_values: false` the only accepted risk is that a
referenced URL's host and port are pinned and returned (see
[`PROVIDERS_AND_CREDENTIALS.md`](PROVIDERS_AND_CREDENTIALS.md#reading-a-secret-back)).
The test route sends the values the reference check approved
(`resolve_authorized_secret`), so a secret swapped between the check and the send is
never used.

**Inline credentials.** Create and update refuse a new inline credential with `400` and
ask for a reference instead, `url`, `webhook_url` and `redis_url` included, so setting up a
webhook, Slack or Redis integration needs a stored secret for its URL. Only
`signing_secret` (for every integration type) may still be sent inline, and a new one must
be at least 32 characters; a credential value made only of `${VARIABLE}` references is not
refused either. A credential sent both inline and by reference is refused. The test route
accepts inline values, since it stores nothing.

**Credentials saved inline earlier.** Inline credentials saved before references are
migrated to the secrets store automatically on every switch to Active (at startup in Active
mode and on each promotion), before the instance reports ready; a Standby never migrates.
Every integration is covered, active or disabled. `signing_secret` and values made only of
`${VARIABLE}` references stay inline. Each credential becomes a secret in the integration's
tenant, named `integration-<id>-<key>` (`integration-<id>-header-<name>` for a header,
lowercased, with any character a secret id cannot hold replaced by `_`, and `-1`, `-2` and so
on added when the id is taken) and tagged `migrated-from-integration`, `integration:<id>` and
`field:<key>` (`field:headers.<Name>` for a header). The inline value is replaced with
`<key>_secret_id` or an entry in `headers_secret_id`, and migrated URLs are pinned as a save
would pin them, without the save-time destination check, since delivery already refuses a
host the rules do not allow. An inline value stored next to a reference for the same field
is dropped when that reference resolves in the integration's tenant, because delivery already
sends the referenced secret; when it does not resolve, the integration is left as it is and
named in the warning.

A secret migrated from an integration that belongs to no tenant, which includes every
integration created in the dashboard, also belongs to no tenant, and any tenant may reference
a secret that belongs to no tenant. Any tenant whose access token or role holds
`secrets.view` can therefore use these secrets, for example from a Surface pointed at a host
it controls, whatever `secrets.reveal_values` is set to (see
[`PROVIDERS_AND_CREDENTIALS.md`](PROVIDERS_AND_CREDENTIALS.md#reading-a-secret-back)).
Rotating a secret does not change this, since the rotated secret still belongs to no tenant.
Two controls work: keep `secrets.view` off tenant access tokens and roles, or assign the
integration to a tenant before upgrading, so its secrets are created in that tenant. Rotate
only values that may already have leaked. Moving an integration to another tenant
changes only its owner, not the tenant of the secrets it references, and delivery resolves
references for the integration's current tenant. An integration that belonged to a tenant
stops delivering once it is moved to another tenant or to appliance-wide, until its
references point at secrets its new owner may use.

The secrets are written first and the integration is saved last, so a run that stops part
way finishes on the next one: it reuses a secret an earlier run wrote when that secret holds
the inline value, and otherwise creates a new one. A secret counts as an earlier run's only
when it carries all three tags, belongs to the integration's tenant and has an id the
migration generates, so a secret someone else tagged is never used or changed. An integration
whose secret write fails, or that is saved through the API while it is being migrated, keeps
its inline credentials, is named in a warning, and is retried on the next switch to Active.
When the integration changed or was deleted during the run, the secrets that run created for
it are deleted, apart from any the changed integration references; when it cannot be read
again or written, they are kept for the next run to reuse.
The check for a concurrent save re-reads the integration just before writing it, so it is
best effort: a save that lands between that read and the write is overwritten. A credential
that is not a string stays inline and is named in the warning, while the integration's other
credentials are migrated. A `<key>_secret_id` that is `null` or empty names no secret, so the
inline value next to it is migrated rather than dropped. When the references an integration
already held no longer resolve to its pin, the migration keeps the old pin and logs a warning,
so deliveries stay refused until a save confirms the new destination. A demotion stops the
migration, and the destination pinning that follows it, before the next integration. Logs name integration ids, fields and secret ids only, with
one `security_audit` line (`integration_credential_migrated`) per credential moved.
Releases before 0.1.18 cannot read migrated integrations, so take a backup before upgrading.
Any signed-in user could read integration credentials before 0.1.18, so rotate the
URLs, signing secrets and other credentials saved before then. Inline credentials are
stored in the definition files, which are encrypted when encryption at rest is enabled (see
[`ENCRYPTION_AT_REST.md`](ENCRYPTION_AT_REST.md)).

**Pinned destination.** A save resolves each `url_secret_id`, `webhook_url_secret_id` and
`redis_url_secret_id` and each `Host`, `X-Forwarded-Host` or `Forwarded` header in
`headers_secret_id`, refuses with `400` a referenced webhook or Slack URL whose host the
[strict outbound policy](#strict-outbound-policy) refuses (each delivery also checks the addresses a
host name resolves to), and records where they send in
`pinned_destination`: each URL's host and port (the scheme's default port when it names
none) and a SHA-256 digest of each routing header. Every delivery resolves the references
again and is refused, without a retry, when they resolve to a different host, port or
routing header, so editing a referenced secret's value cannot move the integration: save the
integration again to confirm the new destination. Confirming a moved destination is choosing
where the integration's secrets go, so a save whose references now resolve somewhere other
than the pin, or a test of a saved integration that would send there, is refused with `403`
unless the caller holds `secrets.view` (checked first, as above), and for everyone while
`secrets.reveal_values` is `false` unless every reference is the URL its type delivers to and
the saved signing secret does not follow the move; a rename or status change alone cannot
confirm it. A save that keeps the saved references but whose referenced URL now fails the
pin (not a URL, or one the policy refuses), a test of a saved integration whose referenced
URL is no longer a URL with a host, and either one whose referenced secret is missing or no
longer usable, are refused for a caller without `secrets.view` with that same `403` (`A secret this integration references changed;
confirming it needs secrets.view`) before any reason, so the answer does not describe the
new value or say whether the secret moved, no longer holds an allowed URL or is gone; a save
or trigger that succeeds still shows the reference resolves to the pin (an accepted risk, see
[`PROVIDERS_AND_CREDENTIALS.md`](PROVIDERS_AND_CREDENTIALS.md#reading-a-secret-back)). A test at the pinned host of a URL the
policy refuses gets the fixed `400` described under [Publishers](#publishers). A caller
holding `secrets.view` gets the reason. A secret whose URL keeps its host and port
(a rotated Slack webhook path, for example) keeps delivering. The server sets
`pinned_destination` and ignores one a request sends; responses return each URL's host and
port, so the dashboard shows the host, and leave out the routing header digests. Whether a
save or test keeps the saved destination is decided by one rule, the one the destination lock
uses, so a field left blank by the dashboard is not a new destination. On every switch to
Active, after the credential migration, an integration saved with such references but
without a pin is pinned once, and the active integrations' configurations are validated in
the background once the instance reports ready; one that cannot be pinned (its secret is missing or not a URL) is refused at
delivery until it is saved again.

**Responses.** List, read, create and update leave every stored inline credential out of
`configuration`, including credential headers inside `headers`. References, other headers,
templates and empty values are returned as stored.

**Updates.** An update replaces `configuration`, except that a stored inline credential the
request leaves out, or sends as `""`, is kept (a template one too, since a form may have no
field for it), and `null` clears it; inside `headers`, a
left-out credential header is kept and `"Name": null` removes it, and `"headers": null`
removes every stored header. A reference left out is not kept, since the API returns it and a
client sends it back like any other visible field. A reference sent for a
stored inline credential replaces it. The test route keeps credentials the same way when it
is given an `integration_id`; without one it sends the inline values it is given and stores
nothing. A request that sends the `********` placeholder is refused with `400` naming the
field.

**Destination lock.** A kept credential that is not a template is refused with `400` ("Re-enter the credentials
when changing where this integration sends") when the request changes the integration
`type`, any of `url`, `webhook_url`, `redis_url`, `smtp_host`, `smtp_port`, `brokers`,
`host`, `platform` or `region` (inline or by its `<key>_secret_id` reference), adds,
removes or changes a `Host`, `X-Forwarded-Host` or `Forwarded` header (in `headers` or
`headers_secret_id`), turns an encrypted SMTP connection into a plaintext one, or changes
the protocol a Kafka stream connects with (its `security_protocol`, or without one the
`auth_type` rule under _Kafka connection_), a move to TLS included, or the SASL mechanism
it authenticates with (its `sasl_mechanism`, `PLAIN` under the `auth_type` rule), a move to
SCRAM included. The same change of a
Kafka stream that keeps its `sasl_password_secret_id` counts as pairing that secret with a
new destination, so it needs `secrets.view`, on a save and on a test of the saved
integration alike. This
includes the webhook `signing_secret`, since a signature made with it can be replayed to
the real receiver. A missing field, `null` and `""` all count as unset, so a form that sends
empty fields it never stored does not change the destination. A credential held by
reference is not locked by this rule, since the caller names the secret, its tenancy is
checked and pairing it with a new destination needs `secrets.view` (see above; for a caller
without it, that `403` comes before this `400`), but a destination held by reference is: swapping `url_secret_id` cannot carry a kept credential
to the new URL, and editing the referenced secret's value is caught by the pinned
destination.

## Events

### LLM Surface events

Delivered to the integrations in the surface's `integrations` list, each a
`PipeIntegrationMapping` of `integration_id`, `event_types` and `variables`, merged with
`[surface_defaults] pipe_integrations` in `config.toml` (a default the surface already maps
gains any missing event types). An empty `event_types` receives every event.
([`pipe_integration_triggers.rs`](../src/integrations/pipe_integration_triggers.rs))

| Event | When | Values beyond the common ones |
| --- | --- | --- |
| `pipe.created`, `pipe.updated`, `pipe.deleted` | The surface is saved or deleted | `SURFACE_ID`, `SURFACE_NAME`, `SURFACE_TYPE`, `SURFACE_PROVIDER`, `SURFACE_MODEL`, `SURFACE_ENABLED`, `GOVERNANCE_ENABLED`, `TENANT_ID` |
| `pipe.executed` | A request completed, buffered or streamed | `SURFACE_ID`, `SURFACE_NAME`, `SURFACE_PROVIDER`, `SURFACE_MODEL`, `INPUT_TOKENS`, `OUTPUT_TOKENS`, `TOTAL_TOKENS`, `COST_USD`, `CURRENCY`, `LATENCY_MS`, `TRACE_ID`, `SPAN_ID`, `PARENT_SPAN_ID`, `TRACE_SOURCE`, `TENANT_ID`, `STREAMING`, `SUCCESS`, `RECORD_ID`, `REQUEST_CONTENT`, `RESPONSE_CONTENT` |
| `pipe.error` | A request failed or was refused | `SURFACE_ID`, `SURFACE_NAME`, `ERROR_MESSAGE`, `TENANT_ID`, `TRACE_ID`, `SPAN_ID`, `PARENT_SPAN_ID`, `TRACE_SOURCE` |
| `pipe.budget.threshold_reached` | Monthly spend crossed the alert threshold | `SURFACE_ID`, `SURFACE_NAME`, `MONTH`, `TOTAL_SPENT_USD`, `BUDGET_LIMIT_USD`, `USAGE_PERCENTAGE`, `REMAINING_BUDGET_USD` |
| `pipe.budget.exceeded` | Monthly spend passed the budget | As above, with `OVERSPEND_USD` instead of `REMAINING_BUDGET_USD` |
| `pipe.usage_alert`, `pipe.cost_spike` | A usage alert tripped (cost or token threshold, error rate), or a cost spike over the rolling baseline | `SURFACE_ID`, `SURFACE_NAME`, `ALERT_TYPE`, `THRESHOLD`, `OBSERVED`, `BASELINE`, `MESSAGE` |
| `member.auto_provisioned` | A caller was provisioned as a new Member | `MEMBER_ID`, `MEMBER_LABEL`, `MEMBER_IDENTIFIER`, `TEAM_IDS`, `TEAM_NAMES` |
| `drift.detected`, `drift.resolved` | The Drift Harness found drift, or drift ended | `SURFACE_ID`, `SURFACE_NAME`, `DRIFT_STATUS`; `drift.detected` also `DRIFT_DIMENSION`, `DRIFT_BASELINE`, `DRIFT_CURRENT`, `DRIFT_DELTA` |
| `model.deprecated`, `model.retiring`, `model.retired` | A model the surface uses reached a [lifecycle notice](PROVIDERS_AND_CREDENTIALS.md#lifecycle-notices) stage: deprecated, 30 or 7 days before retirement (`model.retiring`), or retired | `SURFACE_ID`, `SURFACE_NAME`, `MODEL`, `MODEL_LIFECYCLE_STAGE`, `MODEL_RETIRES_AT`, `MODEL_REPLACEMENT`, `MODEL_CONFIG_URL`, `TENANT_ID` |

#### Event id and occurrence time

Every event a webhook or stream integration receives carries `event_id` and `occurred_at` at
the top level of its body, whatever the integration's template writes there, and no
top-level `timestamp`. Agent Stream fixes both when it creates the event: `event_id` is a
random UUID in lower-case hyphenated form, and `occurred_at` is the time the event happened,
in RFC 3339 with an offset. That is the appliance's clock when the event is created; for an
audit record, the `event_id` and `occurred_at` the record stores (see
[Governance audit forwarding](#governance-audit-forwarding)); for a Governance Record, the
record's own time; for a Connection Point message, the time it was received, whose id is then
the event id. A manual trigger through the
Management API is one event with its own id and time; an `EVENT_ID` or `OCCURRED_AT` among
its variables is replaced. Every destination of the event and every retry sends the same two
values, so a consumer can count a delivery once and place it at the time it happened.
Neither value is derived from the request or the caller. An embedded audit record carries the
same `event_id` and `occurred_at` as the delivery around it, and no `timestamp`. Any other
`timestamp` key inside the body is sent as written, and a signed Governance Record is sent
exactly as it was signed. Slack, email and Langfuse messages are not changed.

Templates read the two values as `EVENT_ID` and `OCCURRED_AT`. `TIMESTAMP` is a deprecated
name for `OCCURRED_AT` and renders the same value. Each time the appliance becomes Active it
logs one warning for each saved integration whose template or webhook custom header still
uses `TIMESTAMP`, or whose webhook or stream template writes a top-level `timestamp` key; the
warning names the integration's id and name only.

`pipe.executed`, `pipe.error`, the budget, usage-alert, drift and model lifecycle events
also carry `event_id` and `occurred_at` in `NEW_STATE`.

`NEW_STATE` carries the event's full JSON:

- `pipe.executed`: the execution, including `trace_id`, `span_id`, `parent_span_id`,
  `trace_source`, `usage_by_stage`, `member_id`, `team_ids`, `team_names` and `tenant_id`.
- `pipe.error`: `error`, `stage`, `trace_id`, `span_id`, `parent_span_id`, `trace_source`,
  `tenant_id`, the rejection `categories` (`{id, label}`) of a content block, and the `code` of
  a team-gate (`stage: team_gate`) or usage-limit (`stage: usage_limit`) refusal.

`span_id` is the request's own span, 16 lowercase hexadecimal digits; `parent_span_id` is the
span a valid `traceparent` named, absent otherwise; `trace_source` is `header` when the trace id
came from `traceparent` or `X-Gateway-Trace-Id` and `minted` when Agent Stream started the trace.
All three, and their variables, are absent for an event raised outside a request, such as a
Sandbox execution.

`pipe.error` also names the request's caller the way its Governance Record does:
`caller_identity_hash` (the peppered hash of the caller's canonical key, never the key itself),
`caller_identity_kind`, and `caller_identity_verified` (true when a JWT claim, an mTLS
certificate field or an API key's name named the caller, false when a request header or body
field did), with `member_id`, `caller_auth_method` (`jwt_bearer`, `api_key` or `mtls`) and
`principal_key`. Each is absent when the request names no caller. No API key name, JWT
subject, certificate principal or header value reaches the event.
- Lifecycle events: `id`, `name`, `description`, `surface_type`, `provider`, `model`,
  `enabled`, `status`, `tenant_id`, `governance_enabled`, `governance_export_otel` and
  `governance_export_integrations`, with the surface defaults applied. `OLD_STATE` is empty on
  create and `NEW_STATE` on delete.
- Model lifecycle events: `surface_id`, `surface_name`, `model`, `stage`, `retires_at`,
  `replacement`, `config_url` (a dashboard path) and `tenant_id`. Each stage fires once per
  surface and model, under the same record as the dashboard notice. A surface whose mapping
  has an empty `event_types` receives them too.

`REQUEST_CONTENT` and `RESPONSE_CONTENT` are filled only when the surface sets
`log_requests` and `log_responses`; both are off by default. A usage alert also reaches the
integrations listed on the alert itself, and a drift event goes only to the integrations
selected in the Drift Harness when any are (see [`LLM_DRIFT.md`](LLM_DRIFT.md)).

![A breach and anomaly alert on an LLM Surface: a cost-per-request alert with a 0.5 USD ceiling that notifies a selected Slack integration](assets/diagrams/screenshot-integrations-usage-alert.png)

### Governance Records

Each signed Governance Record is sent, as `governance.record`, to the integration ids in the
surface's governance export and in `[surface_defaults.governance_export] integrations`
([`src/governance/sink.rs`](../src/governance/sink.rs)). Use the `llm_governance` category:
its values are `RECORD_ID`, `SURFACE_ID`, `SURFACE_NAME`, `CONTENT_HASH`, `PREV_RECORD_HASH`,
`TIMESTAMP` (the record's time), `CREDENTIAL` (the signed credential, also the message body
and `NEW_STATE`) and `RECORD`. A webhook or stream delivery of a record carries the record's
`event_id` and `occurred_at` at its top level, beside the signed credential, which it leaves
as signed. Export is best effort and never affects the request or the local record. See
[`GOVERNANCE_RECORDS.md`](GOVERNANCE_RECORDS.md).

### Gateway and user events

| Resource | Events | Trigger configuration |
| --- | --- | --- |
| Gateway record | `gateway.created`, `gateway.updated`, `gateway.deleted`, `gateway.status_changed`, `gateway.accessed` | `GET`, `PUT /api/v1/gateways/{id}/integrations` (`GET` needs `gateways.view` from an access token with explicit scopes; `PUT` needs `gateways.edit`) |
| Dashboard user | `user.created`, `user.approved`, `user.updated`, `user.deleted`, `user.login`, `user.accessed` | `GET`, `PUT /api/v1/users/integrations` (`GET` needs `integrations.view` from an access token with explicit scopes; `PUT` needs `integrations.edit`) |

`user.approved` fires when a new user is approved with a role other than administrator, and
when an administrator approves a deleted user's kept record again, together with `user.updated`
in both cases. The event for a kept record carries the user id and `sign_in_method` in
`NEW_STATE`, never the provider account; `USERNAME` is the user id and `USER_EMAIL` is empty
until the user's next sign-in.

A trigger configuration is `{"integration_integrations": [{"integration_id", "event_types",
"variables"}]}`, stored under the integration triggers directory (`gateways/{id}/`,
`users/`). An event is delivered to an integration that is active, in the resource's own
category or `general`, listed in the configuration, and whose `event_types` include the event
or are empty. `variables` adds custom values; an event value of the same name replaces a
custom value, so do not name a custom variable after an event value such as `OUTCOME`. Saving refuses with `400` an integration that
does not exist, that the resource cannot reference (a user configuration takes only
integrations without a tenant; a gateway's takes its own tenant's or untenanted ones), that
is outside the caller's token scope, or that is an `audit` integration.

Gateway values: `GATEWAY_ID`, `GATEWAY_NAME`, `GATEWAY_DESCRIPTION`, `GATEWAY_DID`,
`GATEWAY_TYPE`, `GATEWAY_STATUS`, and `GATEWAY_OLD_STATUS` on a status change. User values:
`USER_ID`, `USERNAME`, `USER_EMAIL`, `USER_ROLE`, `USER_STATUS`, and `OUTCOME`: on
`user.deleted`, `removed` when the record is gone and `kept` when an OIDC or SAML user's record
is kept disabled (see [`DASHBOARD_SIGN_IN.md`](DASHBOARD_SIGN_IN.md#deleting-an-oidc-or-saml-user));
empty on every other user event. The dashboard's generated samples leave `OUTCOME` out, since
they serve every event of the category. A user event's `OLD_STATE` and `NEW_STATE` hold the user
as the user API returns it, without the passkeys and without the provider account (`oidc`,
`saml_id`): the user API shows that account only to readers of users, and configuring a user
integration needs only `integrations.edit`. `sign_in_method` says how the user signs in, and
`USER_ID` identifies the record. `USERNAME` and `username` can still be the OIDC `sub` or the
SAML user ID when another user held the asserted username at sign-in.

### Connection Point invitations

A Connection Point's own `integrations` list (`integration_id` and `variables`) is delivered
when another appliance redeems the point's invitation and the setup is accepted
([`src/gateways/connection_points/webhook.rs`](../src/gateways/connection_points/webhook.rs)).
The subject is `Message on {name}`, the body describes the received message, and the values
include `CP_ID`, `CP_NAME`, `CP_DESCRIPTION`, `GATEWAY_ID`, `MEDIATOR_ID`, `MESSAGE_ID`,
`MESSAGE_TYPE`, `FROM_DID`, `MESSAGE_BODY`, and `EVENT_ID` and `OCCURRED_AT` (the
message's id and the time it was received, which no configured variable replaces; `TIMESTAMP`,
`RECEIVED_AT`, and `DATE`, `TIME` and `DATETIME` in UTC, are that same time, not the time of
delivery). Each integration is delivered in
its own background task. See [`FABRIC.md`](FABRIC.md#pairing).

### Governance Audit forwarding

Every record the audit writer persists to the audit log (policy decisions, audit-control
changes, VP injections, credential delegation) is forwarded once its write is flushed to
every integration that is in the `audit` category, `active`, and has no tenant
([`audit_integration_triggers.rs`](../src/integrations/audit_integration_triggers.rs)). The
integration may be of any type; Email and Slack send one message per record. The event type
is `audit.<category>`:

| Event | Record |
| --- | --- |
| `audit.policy_decision` | An LLM Surface, IDE Surface, appliance-wide or gateway OPA policy allowed or denied a request |
| `audit.audit_configuration_changed` | An administrator changed the audit recording controls |
| `audit.vp_injected` | A signed identity VP was injected into a proxied request or response |
| `audit.token_injected`, `audit.token_refreshed`, `audit.refresh_failed` | A delegated credential was injected, refreshed, or could not be refreshed |
| `audit.consent_granted`, `audit.consent_required` | A user granted OAuth consent, or was asked to |
| `audit.token_revoked`, `audit.user_tokens_revoked`, `audit.token_not_found` | Delegation token revocation and lookup |
| `audit.elicitation_sent`, `audit.elicitation_accepted`, `audit.elicitation_declined`, `audit.elicitation_cancelled`, `audit.elicitation_timed_out` | MCP elicitation outcomes |
| `audit.pre_authorize_blocked` | Pre-authorisation blocked a session for a missing credential |

Every audit record stores its own `event_id`, a random UUID minted when the record is
created, and `occurred_at`, when it was created, so every audit integration, every retry and
any later delivery of one record send the same id and time. A record written by an earlier
release keeps its time as `timestamp` and has no `event_id`: it is read with that time as
`occurred_at` and delivered without an id (see [Known limitations](#known-limitations)).

Values: `EVENT_ID` (the record's `event_id`; unset for a record without one), `OCCURRED_AT`
(the record's `occurred_at`), `AUDIT_RECORD` (the record as JSON, with its `event_id` and
`occurred_at` and no `timestamp`, the same two the delivery carries at its top level,
embedded as a JSON object when it fills a whole
string value of a JSON template, inserted as text elsewhere), `AUDIT_CATEGORY`,
`AUDIT_TRACE_ID`, `AUDIT_SURFACE_ID`, `AUDIT_SURFACE_NAME`, `AUDIT_PROTOCOL`,
`AUDIT_AGENT_DID`, `AUDIT_VIA_FABRIC`, `AUDIT_PRINCIPAL` (the authenticated subject),
`AUDIT_AUTH_METHOD`, `AUDIT_DECISION`, `AUDIT_DENY_REASON`, `AUDIT_POLICY_NAME` (the policy
id when it has no name), `AUDIT_POLICY_VERSION`, `AUDIT_POLICY_CONTENT_HASH`, `AUDIT_VP_JWT`
and `AUDIT_VP_FINGERPRINT`. `AUDIT_PRINCIPAL_EMAIL` and `AUDIT_PRINCIPAL_NAME` are always
empty, because Agent Stream records neither.

On `audit.consent_granted`, `AUDIT_VP_JWT` is the agent's signed workload binding for the
consent: a presentation whose proof `challenge` is the delegation token id and whose `domain`
is this appliance's DID (`create_consent_audit_presentation` in
[`src/identity/vc_issuer.rs`](../src/identity/vc_issuer.rs)). It is kept as evidence, so it
lasts as long as the credential inside it, 365 days. Agent Stream has no API that verifies
it: check it outside the appliance with any W3C Data Integrity verifier
(`eddsa-rdfc-2022`), which verifies its signature and expiry, and confirm that its
`challenge` is the record's `tokenId` and its `domain` is this appliance's DID. It cannot pass
as a live presentation: Agent Stream accepts one only with a challenge it issued and an
`expires` at most 6 minutes ahead, so its VP evidence and Fabric checks refuse it. Every
presentation this appliance sends to a verifier expires 5 minutes after it is signed.

A dispatcher takes records from an intake queue of 4096 and fans each out to one queue of
1024 per integration, so a slow sink does not hold up the audit writer or the other sinks. It
reloads the list of audit integrations at least every 30 seconds. A full queue drops the
record for that sink only; the audit log still holds it. Outcomes are counted in
`agent_stream_audit_forward_total` with `result` `delivered`, `failed` or `dropped`.

Audit records carry VP JWTs and principals, so an `audit` integration is listed, read,
created, edited, deleted and manually triggered only by a caller holding `audit.view`; without
an RBAC guard it is always refused. It cannot belong to a tenant (`400`), cannot be linked from
a gateway, user, identity or Connection Point, and event triggers never deliver to it. Policy
decisions are recorded only while Settings › Security enables auditing and its `policies`
category; see [`OBSERVABILITY.md`](OBSERVABILITY.md#policy-decision-audit).

## Runtime variables and templates

`GET /api/v1/integrations/runtime-variables`
([`runtime_variables.rs`](../src/integrations/runtime_variables.rs)) returns the catalogue by
category, each variable with a name, label, description and example. The dashboard builds its
starting templates from it, for the selected category.

Every category includes the general variables:

| Variable | Value |
| --- | --- |
| `APPLIANCE_ID` | The Appliance ID set in Settings › System Settings (`appliance_id`), filled on every delivery and never from event or caller values; left unfilled while none is set. It is not the appliance DID |
| `EVENT_TYPE` | For example `pipe.executed` |
| `EVENT_ID` | The event's random UUID, the same on every destination and retry ([Event id and occurrence time](#event-id-and-occurrence-time)) |
| `OCCURRED_AT` | RFC 3339, the time the event happened, the same on every destination and retry; for an audit record, its stored `occurred_at`; for a Governance Record, the record's own time |
| `TIMESTAMP` | Deprecated: use `OCCURRED_AT`. RFC 3339, the time the event happened, the same value as `OCCURRED_AT` on every destination and retry |
| `NEW_STATE`, `OLD_STATE` | The resource after and before the event, as JSON |

Placeholders match `integration.variable_pattern` in `agent-stream.json`, by default
`${NAME}`, `${NAME:Label}` (the label is ignored) and `$NAME`. A name starting with
`integration.custom_variable_prefix` (default `_`), such as `${_TEAM_CHANNEL}`, is a custom
variable, filled from a trigger configuration's `variables`. A Surface mapping's variable values
are themselves templates over the event's values. A mapping variable replaces an event value of
the same name, except `EVENT_ID`, `OCCURRED_AT` and `TIMESTAMP`: a mapping variable with one
of these names is ignored, with a warning naming the variable and the integration id, so the
event keeps the id and time the appliance gave it.

Rendering follows the integration's category: only variables in that category's catalogue,
plus custom variables, are replaced; any other placeholder is left as written. An integration
without a category is not validated and has every runtime value substituted. Webhook and
stream templates are substituted inside the JSON structure, so a value cannot break the JSON.

## Delivery and retries

A delivery loads the integration, refuses it when it is not `active`, when its type has no
publisher, or, from an event trigger, when it is an `audit` integration, and then calls the
publisher with retries: up to five, the first after up to one second and the rest after up to
16 seconds each, with random jitter. Every attempt resolves the integration's secrets again
and, for a destination held to the strict outbound policy, checks its address again. Only a
transient failure is retried:

| Destination | Transient |
| --- | --- |
| Webhook, Slack, Langfuse | A connection that cannot be made or is lost before an answer, a timeout, and the answers `408`, `425`, `429`, `500`, `502`, `503` and `504` |
| Kafka | Message timed out, queue full, all brokers down, broker transport failure, request or operation timed out, leader not available, not leader for partition, broker or replica not available, network exception, not enough replicas (before or after append) |
| Redis | A connection that cannot be made or is lost (broken pipe, reset, end of stream), and a timeout. An entry may already be appended when the connection is lost; the retry carries the same `event_id` |
| Kinesis, Pulsar, email | A connection that cannot be made, and a timeout |

Every other failure is tried once: any other `4xx` (authentication and request errors among
them), a configuration error, a secret that cannot be resolved, a destination the address
check refuses, before the request or when the connection is made, a webhook, Slack or
Langfuse destination whose TLS certificate fails verification, a payload that cannot be
serialised. A DNS lookup that fails or returns no address is a connection that cannot be
made. A `Retry-After` of whole seconds on a
`429` or `503` makes the next wait at least that long; any other form, an HTTP date
included, is ignored. One delivery stops after 120 seconds, attempts and waits included: an
attempt still running then is cut off, and a wait that would end past it, such as a
`Retry-After` longer than the time left, is not started and ends the delivery at once. Each retried attempt logs one warning with the
integration, the attempt number and the wait, never the error text; the final failure is
logged once. Every delivery's outcome, and every event an integration did not receive
because it is inactive, missing, of an unknown type or the integration store is not
available, is counted in `agent_stream_integration_events_total` (see
[`OBSERVABILITY.md`](OBSERVABILITY.md#metrics)). A retried delivery can arrive more than once;
every webhook or stream copy carries the same `event_id`.

Where a delivery runs:

| Event | Runs |
| --- | --- |
| `pipe.executed` on a buffered response or a Sandbox run | In a spawned task, inside a snapshot of the request's context; the response does not wait for it. Capped, see below |
| `pipe.executed` on a streamed response | In a spawned task after the stream ends. Capped |
| `pipe.error` from a team-gate or usage-limit refusal, or a failed Sandbox run | In a spawned task. Capped |
| `governance.record` export | In a spawned task after the record is stored. Capped; the record is stored whether or not a slot is free |
| Budget events | In a background task, skipped with a warning when 100 background tasks are already running |
| Connection Point invitation integrations | One spawned task per integration |
| `audit.*` | The audit dispatcher queues above |

The capped tasks share `max_in_flight_integration_deliveries` slots (`config.toml`, at least
1, default 1024). Each holds one until it ends, retries and waits included. A Surface event
or Governance Record export raised while every slot is taken is not delivered: the appliance
counts it in `agent_stream_integration_deliveries_dropped_total` and logs a warning that names
no event content, at most once every 10 seconds, whose `dropped` field counts the drops it
stands for, so a slow or failing destination holds
at most that many events and their request and response content, and the request never
waits for a slot. A dropped export leaves its record stored.

Within one event, a surface's matching integrations are delivered one after another. A
delivery still running, or waiting to be retried, when the appliance stops is lost; nothing
records or resends it.

## Known limitations

- `identity.*`, `mediator.*`, `secret.*` and Connection Point lifecycle events
  (`connection_point.created`, `.updated`, `.deleted`, `.connected`, `.error`) are raised but
  not delivered; their trigger functions only log. `PUT /api/v1/identities/integrations`
  stores a configuration that nothing reads yet.
- The `pipe` catalogue lists the surface variables but not the execution, budget, alert or
  member values (`INPUT_TOKENS`, `COST_USD`, `REQUEST_CONTENT`, `MONTH`, `ALERT_TYPE`,
  `MEMBER_ID` and others). A `pipe` template that names them is refused on save and would not
  be substituted; read them from `${NEW_STATE}`, or use an integration without a category.
- A delivery to an email or stream destination the check refuses fails, and the appliance
  log names the refused setting. An integration saved with an internal destination before
  this check stops delivering until its destination changes. Only `integrations.edit`
  holders can set, test or trigger a destination.
- The Pulsar client resolves the checked host name again when it connects, and connects to
  the broker a topic lookup redirects it to, so a service URL that passed the check can steer
  the client to an internal address. Closing it needs a connect hook in the client.
- The Kafka client resolves each checked broker name again when it connects, and then
  connects to the brokers the cluster's metadata advertises, so a broker that passed the
  check can steer the client to an internal address.
- The example `agent-stream.json` does not list the `langfuse` type, so add it to
  `integration.types` before creating a Langfuse integration.
- Audit log rows are never rewritten. A row written before rows carried an `event_id` keeps
  its time as `timestamp` on disk and has no `event_id`; the audit APIs answer it with that
  time as `occurred_at` and no `event_id`, and a storage export keeps it as stored.
- An earlier release cannot read an audit row written in the current shape: it requires
  `timestamp`, skips a row without one, and so leaves every row written since the upgrade out
  of its `GET /api/v1/audit` and `GET /api/v1/delegation-audit` pages, their totals and
  category counts, and the dashboard's audit views. The rows stay in the file and are read
  again after upgrading.

## Related

- [`OBSERVABILITY.md`](OBSERVABILITY.md): Langfuse export, policy audit, metrics.
- [`GOVERNANCE_RECORDS.md`](GOVERNANCE_RECORDS.md): the records exported as `governance.record`.
- [`LLM_DRIFT.md`](LLM_DRIFT.md): drift events and the Drift Harness integration selection.
- [`USAGE_LIMITS_AND_ATTRIBUTION.md`](USAGE_LIMITS_AND_ATTRIBUTION.md): budgets, usage alerts, Members and Teams.
- [`FABRIC.md`](FABRIC.md): gateway records and Connection Point invitations.
- [`RBAC.md`](RBAC.md): `integrations.edit`, `integrations.delete`, `audit.view`.
- [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md): tenant and token scope on integration references.
- [`ENCRYPTION_AT_REST.md`](ENCRYPTION_AT_REST.md): encryption of stored definitions.
- [`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md): `integration` in `agent-stream.json`, `[surface_defaults]`.
