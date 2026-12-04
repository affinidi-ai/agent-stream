Feature: IDE Surface calls counted once
  A call an IDE Surface dispatches shows on both the IDE Surface and the LLM Surface that served it, while every appliance-wide total counts it once.

  Scenario: A call the Judge refuses counts once on each Surface, with the Judge's usage
    Given provider "bravo" can return chat completions
    And Judge provider "judge" classifies prompts as "unsafe"
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" uses Judge provider "judge" to reject classification "unsafe"
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    When the caller sends a chat completion request for model "alpha" to IDE Surface "developer-tools"
    Then the request is rejected by the Judge
    And provider "bravo" received no chat completion requests
    And provider "judge" received 1 chat completion request
    And LLM Surface "alpha-chat" counts the refused call once, with 10 tokens
    And IDE Surface "developer-tools" counts the refused call once, with 10 tokens
    And the spend report counts 10 tokens across every Surface
    And the appliance-wide request count is 1 with 1 failed

  Scenario: A call the Jury refuses after the model answered counts once on each Surface, with its spend
    Given provider "bravo" returns chat completion "Draft answer"
    And Jury provider "jury" rejects responses containing "draft"
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" uses Jury provider "jury" with no redrives
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    When the caller sends a chat completion request for model "alpha" to IDE Surface "developer-tools"
    Then the request is rejected by the Jury
    And provider "bravo" received 1 chat completion request
    And provider "jury" received 1 chat completion request
    And LLM Surface "alpha-chat" counts the refused call once, with 20 tokens
    And IDE Surface "developer-tools" counts the refused call once, with 20 tokens
    And the spend report counts 20 tokens across every Surface
    And the appliance-wide request count is 1 with 1 failed

  Scenario: A response-cache hit through an IDE Surface counts once on each Surface
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "alpha-chat" for route "/ide-alpha-chat" targeting provider "bravo"
    And LLM Surface "alpha-chat" uses an exact response cache for 60 seconds
    And the operator has published IDE Surface "developer-tools" for route "/ide-chat"
    And IDE Surface "developer-tools" publishes LLM Surface "alpha-chat" as model "alpha"
    And the caller has cached a chat completion for model "alpha" through IDE Surface "developer-tools"
    When the caller sends a chat completion request for model "alpha" to IDE Surface "developer-tools"
    Then the caller receives a successful chat completion from provider "bravo"
    And the response reports a cache hit
    And provider "bravo" received 1 chat completion request
    And LLM Surface "alpha-chat" request count is 2 with 1 served from the response cache
    And IDE Surface "developer-tools" request count is 2 with 1 served from the response cache
    And the spend report counts 10 tokens across every Surface
    And the appliance-wide request count is 2 with 0 failed
