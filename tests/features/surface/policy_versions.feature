Feature: Policy versions
  Operators see the version Agent Stream stored each time they create or change a policy.

  Scenario: Creating a policy answers with the policy as stored
    When the operator creates the LLM policy "allow-all" without a creation time
    Then the answer shows policy "allow-all" as stored, at version 1

  Scenario: Changing a policy's rules answers with its new version
    Given the operator has created the LLM policy "allow-all"
    When the operator changes the rules of policy "allow-all" in the copy it last read
    Then the answer shows policy "allow-all" as stored, at version 2
