Feature: LLM Surface integration events
  An LLM Surface reports each request it serves to the operator's integration as an event that carries the caller's trace.

  Scenario: A completed request reports the caller's trace to the operator's integration
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "traced-chat" for route "/traced-chat" targeting provider "bravo"
    And LLM Surface "traced-chat" reports its events to an integration
    When the caller sends a chat completion request to LLM Surface "traced-chat" with a traceparent set
    Then the caller receives a successful chat completion from provider "bravo"
    And the integration receives a surface execution
    And the surface execution continues the caller's trace
    And the surface execution names the caller's span as its parent span
    And the surface execution names a span of its own

  Scenario: A completed request reports an event id and its occurrence time to the operator's integration
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "traced-chat" for route "/traced-chat" targeting provider "bravo"
    And LLM Surface "traced-chat" reports its events to an integration
    When the caller sends a chat completion request to LLM Surface "traced-chat" with a traceparent set
    Then the caller receives a successful chat completion from provider "bravo"
    And the integration receives a surface execution
    And the surface execution carries an event id
    And the surface execution says when it occurred

  Scenario: A streamed request reports the caller's trace to the operator's integration
    Given provider "bravo" can stream chat completion "Hello from bravo"
    And the operator can use the Admin API
    And the operator has published LLM Surface "traced-chat" for route "/traced-chat" targeting provider "bravo"
    And LLM Surface "traced-chat" reports its events to an integration
    When the caller requests a streamed chat completion from LLM Surface "traced-chat" with a traceparent set
    Then the caller receives an OpenAI-compatible event stream containing "Hello from bravo"
    And the integration receives a surface execution
    And the surface execution continues the caller's trace
    And the surface execution names the caller's span as its parent span
    And the surface execution names a span of its own
