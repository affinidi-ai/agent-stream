Feature: Usage list access
  Operators read every Member's and Team's enforced usage, and the usage history, through the Admin API; each needs its view permission, and a token restricted to named Members or Teams sees only those.

  Scenario: An operator reads each Member's and Team's enforced usage
    Given provider "bravo" can return chat completions
    And the operator can use the Admin API
    And the operator has published LLM Surface "accounted-chat" for route "/accounted-chat" targeting provider "bravo"
    And member "dana" is identified by header "X-Caller-Email" value "dana@example.com"
    And team "payments" contains member "dana" without a usage cap
    And LLM Surface "accounted-chat" enforces member and team usage
    When member "dana" invokes LLM Surface "accounted-chat"
    Then the caller receives a successful chat completion from provider "bravo"
    And the Members usage list reports 10 total tokens for member "dana"
    And the Members usage list shows member "dana" with its spend, tokens and budget period
    And the Teams usage list reports 10 total tokens for team "payments"
    And the Teams usage list shows team "payments" with its spend and tokens

  Scenario: A fresh appliance reports no usage counted twice
    Given the operator can use the Admin API
    When the operator requests the usage history
    Then the usage history marks no period as counted twice

  Scenario: A user without Member view permission cannot read the Members usage list
    Given the operator can use the Admin API
    And user "carol" has signed in
    When human user "carol" requests the Members usage list
    Then the usage request is forbidden

  Scenario: A user without Team view permission cannot read the Teams usage list
    Given the operator can use the Admin API
    And user "carol" has signed in
    When human user "carol" requests the Teams usage list
    Then the usage request is forbidden

  Scenario: A management access token without metrics permission cannot read the usage history
    Given the operator can use the Admin API
    And management access token "surface-reader" for base user "alice" is limited to "pipes.view"
    When management access token "surface-reader" requests the usage history
    Then the usage request is forbidden

  Scenario: A token restricted to one Member lists only that Member's usage
    Given the operator can use the Admin API
    And member "dana" belongs to tenant "tenant-a"
    And member "erin" belongs to tenant "tenant-a"
    And management access token "dana-only" for tenant "tenant-a" is limited to Member "dana"
    When management access token "dana-only" requests the Members usage list for tenant "tenant-a"
    Then the usage list names only member "dana"

  Scenario: A token restricted to one Team lists only that Team's usage
    Given the operator can use the Admin API
    And member "dana" belongs to tenant "tenant-a"
    And member "erin" belongs to tenant "tenant-a"
    And team "payments" of tenant "tenant-a" contains member "dana"
    And team "search" of tenant "tenant-a" contains member "erin"
    And management access token "payments-only" for tenant "tenant-a" is limited to Team "payments"
    When management access token "payments-only" requests the Teams usage list for tenant "tenant-a"
    Then the usage list names only team "payments"
