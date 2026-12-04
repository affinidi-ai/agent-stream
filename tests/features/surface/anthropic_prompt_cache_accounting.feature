Feature: Anthropic prompt-cache accounting
  Anthropic reports the prompt tokens it wrote to or read from its prompt cache apart from its input tokens. Operators see every prompt token a call processed counted once, while callers keep the usage Anthropic reported.

  Scenario: A streamed answer counts the prompt-cache tokens once
    Given provider "bravo" answers chat completions in the Anthropic Messages format
    And provider "bravo" reports prompt-cache usage of 1000 written and 2000 read tokens
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "accounted-chat" for route "/accounted-chat" targeting provider "bravo"
    When the caller requests a streamed chat completion from LLM Surface "accounted-chat"
    Then the caller receives an OpenAI-compatible event stream containing "hello from bravo"
    And LLM Surface "accounted-chat" telemetry reports 3011 input tokens
    And LLM Surface "accounted-chat" telemetry reports 3018 total tokens

  Scenario: A buffered answer counts the prompt-cache tokens once and keeps the provider's usage
    Given provider "bravo" answers chat completions in the Anthropic Messages format
    And provider "bravo" reports prompt-cache usage of 1000 written and 2000 read tokens
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "accounted-chat" for route "/accounted-chat" targeting provider "bravo"
    When the caller sends a chat completion request to LLM Surface "accounted-chat"
    Then the caller receives a successful chat completion from provider "bravo"
    And the answer's usage reports 11 prompt tokens and 7 completion tokens
    And the answer's usage reports 1000 prompt-cache write and 2000 prompt-cache read tokens
    And the response reports 3011 input tokens, 7 output tokens, and 3018 total tokens
    And LLM Surface "accounted-chat" telemetry reports 3011 input tokens
    And LLM Surface "accounted-chat" telemetry reports 3018 total tokens

  Scenario: A cached streamed answer served to a buffered caller keeps the provider's usage
    Given provider "bravo" answers chat completions in the Anthropic Messages format
    And provider "bravo" reports prompt-cache usage of 1000 written and 2000 read tokens
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "cached-chat" for route "/cached-chat" targeting provider "bravo"
    And LLM Surface "cached-chat" uses an exact response cache for 60 seconds
    And the caller has already streamed a chat completion through LLM Surface "cached-chat"
    When the caller sends chat prompt "Say hello through Agent Stream" to LLM Surface "cached-chat"
    Then the response reports a cache hit
    And the caller receives a successful chat completion from provider "bravo"
    And the answer's usage reports 11 prompt tokens and 7 completion tokens
    And the answer's usage reports 1000 prompt-cache write and 2000 prompt-cache read tokens
    And the response reports 3011 input tokens, 7 output tokens, and 3018 total tokens
    And provider "bravo" received 1 chat completion request

  Scenario: A stream cut off before its final usage counts the prompt-cache tokens once
    Given provider "bravo" answers chat completions in the Anthropic Messages format
    And provider "bravo" reports prompt-cache usage of 1000 written and 2000 read tokens
    And provider "bravo" cuts off its Anthropic event streams before their final usage
    And the operator can use the Admin API
    And the operator has published Anthropic LLM Surface "accounted-chat" for route "/accounted-chat" targeting provider "bravo"
    When the caller requests a streamed chat completion from LLM Surface "accounted-chat"
    Then the response status is 200
    And provider "bravo" received 1 chat completion request
    And LLM Surface "accounted-chat" telemetry reports 3011 input tokens
