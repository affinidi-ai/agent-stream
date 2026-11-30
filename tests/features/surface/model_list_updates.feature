Feature: Model list updates
  Users who can manage the model list are told when Affinidi Well publishes a newer one, and install it from the notification.

  Scenario: An administrator is told when a new model list is published
    Given Affinidi Well publishes model lists for the appliance
    And administrator "ada" has signed in
    And human user "uma" has signed in without permission to manage the model list
    When Affinidi Well publishes model list "1.0.4" adding model "gpt-5-mini"
    Then administrator "ada" is notified that model list "1.0.4" is available
    And human user "uma" is not notified about the model list

  Scenario: An administrator installs a new model list from the notification
    Given Affinidi Well publishes model lists for the appliance
    And administrator "ada" has signed in
    And Affinidi Well has published model list "1.0.4" adding model "gpt-5-mini"
    And administrator "ada" has been notified that model list "1.0.4" is available
    When administrator "ada" installs the model list from the notification
    Then model list "1.0.4" is installed with model "gpt-5-mini"
    And the model list notification of administrator "ada" is read
