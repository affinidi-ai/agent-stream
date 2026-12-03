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
