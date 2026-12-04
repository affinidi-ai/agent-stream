Feature: LLM Surface provider trace headers
  An LLM Surface sends a caller's trace headers to no provider: a provider is a third party.

  Scenario: A caller's trace headers do not reach the provider
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "traced-chat" for route "/traced-chat" targeting provider "bravo"
    When the caller sends a chat completion request to LLM Surface "traced-chat" with a traceparent, a tracestate and a gateway trace id set
    Then the caller receives a successful chat completion from provider "bravo"
    And provider "bravo" did not receive header "traceparent"
    And provider "bravo" did not receive header "tracestate"
    And provider "bravo" did not receive header "X-Gateway-Trace-Id"

  Scenario: A streamed request's trace headers do not reach the provider
    Given provider "bravo" can stream chat completion "Hello from bravo"
    And the operator can use the Admin API
    And the operator has published LLM Surface "traced-chat" for route "/traced-chat" targeting provider "bravo"
    When the caller requests a streamed chat completion from LLM Surface "traced-chat" with a traceparent, a tracestate and a gateway trace id set
    Then the caller receives an OpenAI-compatible event stream containing "Hello from bravo"
    And provider "bravo" did not receive header "traceparent"
    And provider "bravo" did not receive header "tracestate"
    And provider "bravo" did not receive header "X-Gateway-Trace-Id"
