Feature: IDE Surface Anthropic pass-through
  Operators let Anthropic-native callers reach Anthropic LLM Surfaces through an IDE Surface with their requests and answers unchanged.

  Scenario: An Anthropic Messages request reaches an Anthropic LLM Surface unchanged
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    When the caller sends an Anthropic Messages request for model "claude" to IDE Surface "developer-tools"
    Then the caller receives the Anthropic message from provider "bravo" unchanged
    And provider "bravo" received the Anthropic Messages request unchanged

  Scenario: A streamed Anthropic answer reaches the caller unchanged
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    When the caller sends a streamed Anthropic Messages request for model "claude" to IDE Surface "developer-tools"
    Then the caller receives the Anthropic event stream from provider "bravo" unchanged
    And provider "bravo" received the Anthropic Messages request unchanged

  Scenario: A token count reaches the Anthropic LLM Surface unchanged and records no usage
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    And secret "ide-api-keys" contains caller API key "valid-ide-key"
    And IDE Surface "developer-tools" requires "API Key" source authentication using secret "ide-api-keys"
    And the caller has sent an Anthropic Messages request for model "claude" to IDE Surface "developer-tools" with caller API key "valid-ide-key"
    When the caller counts the tokens of an Anthropic Messages request for model "claude" on IDE Surface "developer-tools" with caller API key "valid-ide-key"
    Then the caller receives the token count from provider "bravo" unchanged
    And provider "bravo" received the token count request unchanged
    And LLM Surface "claude-chat" telemetry reports 18 total tokens

  Scenario: A token count without the caller's API key is refused in the Anthropic error format
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    And secret "ide-api-keys" contains caller API key "valid-ide-key"
    And IDE Surface "developer-tools" requires "API Key" source authentication using secret "ide-api-keys"
    When the caller counts the tokens of an Anthropic Messages request for model "claude" on IDE Surface "developer-tools"
    Then the caller is rejected by source authentication in the Anthropic error format
    And provider "bravo" received no token count requests

  Scenario: A routing rule reads the Anthropic Messages request as the caller wrote it
    Given provider "bravo" can return chat completions
    And provider "delta" can return chat completions
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And LLM Surface "claude-chat" routes body field "workload" value "batch" to provider "delta"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    When the caller sends an Anthropic Messages request with body field "workload" value "batch" for model "claude" to IDE Surface "developer-tools"
    Then the caller is told the model cannot be served as an Anthropic pass-through
    And provider "bravo" received no Anthropic Messages requests
    And provider "delta" received no chat completion requests

  Scenario: Without pass-through an Anthropic Messages request is converted for its LLM Surface
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    When the caller sends an Anthropic Messages request for model "alpha" to IDE Surface "developer-tools"
    Then the caller receives an Anthropic message from provider "bravo"
    And provider "bravo" received the chat completion request

  Scenario: The caller's own Anthropic key is sent in place of the LLM Surface's stored key
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And secret "ide-caller-keys" contains caller API key "developer-key"
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And LLM Surface "claude-chat" sends the operator's provider key from secret "operator-anthropic-key"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" requires API key source authentication in header "X-Agent-Stream-Key" using secret "ide-caller-keys"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    And IDE Surface "developer-tools" forwards the caller's own Anthropic credential
    When the caller sends an Anthropic Messages request for model "claude" to IDE Surface "developer-tools" with their own Anthropic key and header "X-Agent-Stream-Key" value "developer-key"
    Then the caller receives the Anthropic message from provider "bravo" unchanged
    And provider "bravo" received the caller's own Anthropic key instead of the operator's

  Scenario: A caller without their own Anthropic credential is refused before the provider is called
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And secret "ide-caller-keys" contains caller API key "developer-key"
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And LLM Surface "claude-chat" sends the operator's provider key from secret "operator-anthropic-key"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" requires API key source authentication in header "X-Agent-Stream-Key" using secret "ide-caller-keys"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    And IDE Surface "developer-tools" forwards the caller's own Anthropic credential
    When the caller sends an Anthropic Messages request for model "claude" to IDE Surface "developer-tools" with header "X-Agent-Stream-Key" value "developer-key" and no Anthropic credential
    Then the caller is told in the Anthropic error format to send their own Anthropic credential
    And provider "bravo" received no Anthropic Messages requests

  Scenario: The caller's own Anthropic sign-in is sent in place of the LLM Surface's stored key
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And secret "ide-caller-keys" contains caller API key "developer-key"
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And LLM Surface "claude-chat" sends the operator's provider key from secret "operator-anthropic-key"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" requires API key source authentication in header "X-Agent-Stream-Key" using secret "ide-caller-keys"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    And IDE Surface "developer-tools" forwards the caller's own Anthropic credential
    When the caller sends an Anthropic Messages request for model "claude" to IDE Surface "developer-tools" with their own Anthropic sign-in and header "X-Agent-Stream-Key" value "developer-key"
    Then the caller receives the Anthropic message from provider "bravo" unchanged
    And provider "bravo" received the caller's own Anthropic sign-in instead of the operator's key

  Scenario: An IDE Surface that sends the caller's own credential refuses other API formats
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And secret "ide-caller-keys" contains caller API key "developer-key"
    And the operator has published Anthropic LLM Surface "claude-chat" for route "/ide-claude-chat" targeting provider "bravo"
    And LLM Surface "claude-chat" sends the operator's provider key from secret "operator-anthropic-key"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" requires API key source authentication in header "X-Agent-Stream-Key" using secret "ide-caller-keys"
    And IDE Surface "developer-tools" publishes LLM Surface "claude-chat" as model "claude"
    And IDE Surface "developer-tools" passes Anthropic Messages requests through
    And IDE Surface "developer-tools" forwards the caller's own Anthropic credential
    When the caller sends a chat completion request for model "claude" to IDE Surface "developer-tools" with header "X-Agent-Stream-Key" value "developer-key"
    Then the caller is told the IDE Surface does not accept that API format
    And provider "bravo" received no chat completion requests
