Feature: IDE Surface personal keys
  Developers sign in and receive a key of their own, so each request through an IDE Surface counts against them and the project it names without an operator handing out keys.

  Scenario: A developer who signs in receives a key of their own
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" counts usage against the member each caller's key names
    And member "dana" is identified by their sign-in "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" attributes usage to the project each request names
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    When "dana@example.com" signs in to IDE Surface "developer-tools" for a personal key
    Then the developer receives a personal key for "dana@example.com" that can name project "payments"

  Scenario: A personal key counts its developer's usage against the project they name
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" counts usage against the member each caller's key names
    And member "dana" is identified by their sign-in "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And team "search" contains member "dana" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" attributes usage to the project each request names
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    And "dana@example.com" has signed in to IDE Surface "developer-tools" for a personal key
    When the developer invokes model "alpha" through IDE Surface "developer-tools" with their personal key for project "payments"
    Then the caller receives a successful chat completion from provider "bravo"
    And team "payments" accounting reports 10 total tokens
    And team "search" accounting reports 0 total tokens

  Scenario: A sign-in that does not verify receives no personal key
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    When the caller asks IDE Surface "developer-tools" for a personal key with a sign-in that does not verify
    Then the caller is told to sign in again
    And provider "bravo" received no chat completion requests

  Scenario: A developer whose member is disabled receives no personal key
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And member "dana" is identified by their sign-in "dana@example.com"
    And the operator has disabled member "dana"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    When "dana@example.com" signs in to IDE Surface "developer-tools" for a personal key
    Then the developer is told their access is disabled

  Scenario: An IDE Surface that has stopped issuing personal keys issues none
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    And the operator has stopped IDE Surface "developer-tools" issuing personal keys
    When "dana@example.com" signs in to IDE Surface "developer-tools" for a personal key
    Then the caller is told the IDE Surface issues no personal keys

  Scenario: A developer's personal key shows the projects they can name now
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" counts usage against the member each caller's key names
    And member "dana" is identified by their sign-in "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" attributes usage to the project each request names
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    And "dana@example.com" has signed in to IDE Surface "developer-tools" for a personal key
    And team "search" contains member "dana" without a usage cap
    When the developer checks their personal key with IDE Surface "developer-tools"
    Then the personal key is confirmed for "dana@example.com" and can name project "search"

  Scenario: A key the IDE Surface did not issue is not confirmed
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And IDE Surface "developer-tools" issues personal keys to developers who sign in
    When the caller checks a personal key that IDE Surface "developer-tools" did not issue
    Then the caller is told the personal key is not accepted
    And provider "bravo" received no chat completion requests
