Feature: IDE Surface project attribution
  Operators attribute each IDE request's usage to the project the caller names, one of the caller's own Teams, so each project's cost can be read on its own.

  Scenario: A request's usage counts against only the project it names
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" enforces member and team usage
    And member "dana" is identified by header "X-Caller-Email" value "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And team "search" contains member "dana" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" attributes usage to the project each request names
    When member "dana" invokes model "alpha" through IDE Surface "developer-tools" for project "payments"
    Then the caller receives a successful chat completion from provider "bravo"
    And provider "bravo" received 1 chat completion request
    And team "payments" accounting reports 10 total tokens
    And team "search" accounting reports 0 total tokens
    And the Teams usage list reports 10 total tokens for team "payments"
    And the Teams usage list reports 0 total tokens for team "search"
    And the Members usage list reports 10 total tokens for member "dana"
    And team "payments" telemetry attributes 10 tokens to member "dana"
    And team "search" telemetry attributes 0 tokens to member "dana"
    And the spend report attributes 10 tokens to team "payments"
    And LLM Surface "alpha-chat" telemetry reports 10 total tokens
    And IDE Surface "developer-tools" telemetry reports 10 total tokens
    And the spend report counts 10 tokens across every Surface

  Scenario: A streamed request's usage counts once against the project it names
    Given provider "bravo" can stream chat completion "Hello from bravo"
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" enforces member and team usage
    And member "dana" is identified by header "X-Caller-Email" value "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And team "search" contains member "dana" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" attributes usage to the project each request names
    When member "dana" streams model "alpha" through IDE Surface "developer-tools" for project "payments"
    Then the caller receives an OpenAI-compatible event stream containing "Hello from bravo"
    And the spend report attributes 10 tokens to team "payments"
    And the spend report attributes 0 tokens to team "search"
    And IDE Surface "developer-tools" telemetry reports 10 total tokens
    And the spend report counts 10 tokens across every Surface

  Scenario: A caller cannot charge a project they are not part of
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" enforces member and team usage
    And member "dana" is identified by header "X-Caller-Email" value "dana@example.com"
    And member "erin" is identified by header "X-Caller-Email" value "erin@example.com"
    And team "payments" contains member "dana" without a usage cap
    And team "search" contains member "erin" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" attributes usage to the project each request names
    When member "dana" invokes model "alpha" through IDE Surface "developer-tools" for project "search"
    Then the caller is refused because project "search" is not one of their Teams
    And provider "bravo" received no chat completion requests

  Scenario: An IDE Surface that requires a project refuses a request that names none
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" enforces member and team usage
    And member "dana" is identified by header "X-Caller-Email" value "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" requires every request to name a project
    When member "dana" invokes model "alpha" through IDE Surface "developer-tools"
    Then the caller is told to name a project
    And provider "bravo" received no chat completion requests
