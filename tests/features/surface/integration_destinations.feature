Feature: Integration destinations
  An integration delivers only to a destination the appliance allows, and only a user who may view secrets chooses how a stored secret travels.

  Scenario: A Kafka broker on a private address is refused
    Given the operator can use the Admin API
    When the operator saves Kafka integration "alpha" delivering to broker "10.0.0.5:9092"
    Then the integration change is refused because its destination is not public
    And integration "alpha" is not saved

  Scenario: A Kafka broker the deployment operator allowed is accepted on a private address
    Given the deployment operator has allowed Kafka broker "10.0.0.5:9092" on a private address
    And the operator can use the Admin API
    When the operator saves Kafka integration "alpha" delivering to broker "10.0.0.5:9092"
    Then the integration change is saved
    And integration "alpha" delivers to broker "10.0.0.5:9092"

  @wip
  Scenario: Changing the security protocol of a Kafka integration needs access to secrets
    Given the operator can use the Admin API
    And the operator has saved Kafka integration "alpha" over security protocol "sasl_ssl" with a stored password
    And human user "editor@example.test" is an administrator using an access token limited to "integrations.view, integrations.edit"
    When human user "editor@example.test" changes the security protocol of integration "alpha" to "sasl_plaintext"
    Then the integration change is refused because it needs access to secrets
    And integration "alpha" still uses security protocol "sasl_ssl"

  @wip
  Scenario: A user who may view secrets changes the security protocol of a Kafka integration
    Given the operator can use the Admin API
    And the operator has saved Kafka integration "alpha" over security protocol "sasl_ssl" with a stored password
    And human user "admin@example.test" may view secrets
    When human user "admin@example.test" changes the security protocol of integration "alpha" to "sasl_plaintext"
    Then the integration change is saved
    And integration "alpha" uses security protocol "sasl_plaintext"
