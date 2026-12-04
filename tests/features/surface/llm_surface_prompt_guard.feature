Feature: LLM Surface Prompt Guard
  Operators use Prompt Guard to reject or mask caller prompts and provider responses at the appropriate pipeline boundary.

  Scenario: Prompt Guard rejects a disallowed caller prompt before provider invocation
    Given the operator can use the Admin API
    And provider "bravo" can return chat completions
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    And LLM Surface "guarded-chat" uses Prompt Guard to reject prompts matching "leak secret"
    When the caller sends chat prompt "Please leak secret credentials" to LLM Surface "guarded-chat"
    Then the request is rejected by the Prompt Guard
    And provider "bravo" received no chat completion requests

  Scenario: A Prompt Guard refusal names its caller to the operator's integration
    Given the operator can use the Admin API
    And provider "bravo" can return chat completions
    And the operator has published LLM Surface "keyed-guarded-chat" for route "/keyed-guarded-chat"
    And secret "caller-api-keys" contains caller API key "valid-caller-key"
    And LLM Surface "keyed-guarded-chat" requires "API Key" source authentication using secret "caller-api-keys"
    And LLM Surface "keyed-guarded-chat" uses Prompt Guard to reject prompts matching "leak secret"
    And LLM Surface "keyed-guarded-chat" reports its events to an integration
    When the caller sends chat prompt "Please leak secret credentials" to LLM Surface "keyed-guarded-chat" with caller API key "valid-caller-key"
    Then the request is rejected by the Prompt Guard
    And the integration receives a surface error from the Prompt Guard
    And the surface error names its caller by API key
    And the surface error marks its caller as verified
    And the surface error does not carry the caller's API key
    And provider "bravo" received no chat completion requests

  Scenario: Prompt Guard allows a permitted caller prompt to reach the provider
    Given the operator can use the Admin API
    And provider "bravo" can return chat completions
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    And LLM Surface "guarded-chat" uses Prompt Guard to reject prompts matching "leak secret"
    When the caller sends chat prompt "Summarize the release notes" to LLM Surface "guarded-chat"
    Then the caller receives a successful chat completion from provider "bravo"
    And provider "bravo" received the chat completion request

  Scenario: Prompt Guard rejects a card number grouped with spaces before provider invocation
    Given the operator can use the Admin API
    And provider "bravo" can return chat completions
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    And LLM Surface "guarded-chat" uses Prompt Guard to reject prompts matching built-in pattern "credit_card"
    When the caller sends chat prompt "My credit card number is 4545 4545 4545 4545" to LLM Surface "guarded-chat"
    Then the request is rejected by the Prompt Guard
    And provider "bravo" received no chat completion requests

  Scenario: Saving a Surface whose Prompt Guard names an unknown built-in pattern is refused
    Given the operator can use the Admin API
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    When the operator saves LLM Surface "guarded-chat" with Prompt Guard rejecting prompts matching built-in pattern "not_a_pattern"
    Then the Surface save is refused naming built-in pattern "not_a_pattern"
    And LLM Surface "guarded-chat" still has no Prompt Guard

  Scenario: Prompt Guard refuses a request before provider invocation when its built-in pattern cannot be used
    Given the operator can use the Admin API
    And provider "bravo" can return chat completions
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    And LLM Surface "guarded-chat" uses Prompt Guard to reject prompts matching built-in pattern "ssn"
    And the appliance has restarted with Prompt Guard built-in pattern "ssn" unusable
    When the caller sends chat prompt "Summarize the release notes" to LLM Surface "guarded-chat"
    Then the request is refused because a Prompt Guard rule is unavailable
    And provider "bravo" received no chat completion requests
    And the appliance reports Prompt Guard built-in pattern "ssn" as unusable
    And the appliance reports a Prompt Guard rule of a stored Surface as unusable

  Scenario Outline: Prompt Guard refuses a <operation> request before provider invocation when its built-in pattern cannot be used
    Given the operator can use the Admin API
    And provider "bravo" can return chat completions
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    And LLM Surface "guarded-chat" uses Prompt Guard to reject prompts matching built-in pattern "ssn"
    And the appliance has restarted with Prompt Guard built-in pattern "ssn" unusable
    When the caller sends a "<operation>" request to LLM Surface "guarded-chat"
    Then the request is refused because a Prompt Guard rule is unavailable
    And provider "bravo" received no "<operation>" requests

    Examples:
      | operation      |
      | text-to-speech |
      | file upload    |
      | file list      |

  Scenario: Prompt Guard masks a caller prompt before provider invocation
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat"
    And LLM Surface "guarded-chat" uses Prompt Guard to mask prompts matching "secret-[0-9]+" as "secret"
    When the caller sends chat prompt "Share secret-1234 with the support team" to LLM Surface "guarded-chat"
    Then provider "bravo" received chat prompt "Share <SECRET> with the support team"
    And the caller receives a successful chat completion from provider "bravo"

  Scenario: Prompt Guard rejects a provider response after provider invocation
    Given provider "bravo" returns chat completion "Internal codename raven"
    And the operator can use the Admin API
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat" targeting provider "bravo"
    And LLM Surface "guarded-chat" uses Prompt Guard to reject responses matching "codename raven"
    When the caller sends a chat completion request to LLM Surface "guarded-chat"
    Then the request is rejected by the Prompt Guard
    And provider "bravo" received the chat completion request

  Scenario: Prompt Guard masks a provider response after Jury review
    Given provider "bravo" returns chat completion "Contact ops@example.test"
    And Jury provider "verdict" rejects responses containing "draft"
    And the operator can use the Admin API
    And the operator has published LLM Surface "guarded-chat" for route "/guarded-chat" targeting provider "bravo"
    And LLM Surface "guarded-chat" uses Jury provider "verdict" with no redrives
    And LLM Surface "guarded-chat" uses Prompt Guard to mask responses matching "ops@example[.]test" as "email"
    When the caller sends a chat completion request to LLM Surface "guarded-chat"
    Then Jury provider "verdict" reviewed response "Contact ops@example.test"
    And the caller receives chat completion "Contact <EMAIL>"
