Feature: Model list updates
  The appliance installs a newer model list from Affinidi Well by itself and tells every user.

  Scenario: A newer model list installs itself
    Given Affinidi Well publishes model lists for the appliance
    And administrator "ada" has signed in
    And poweruser "pat" has signed in
    And user "uma" has signed in
    When Affinidi Well publishes model list "1.0.4" adding model "gpt-5-mini"
    Then model list "1.0.4" is installed with model "gpt-5-mini"
    And administrator "ada" is notified that model list "1.0.4" was installed
    And poweruser "pat" is notified that model list "1.0.4" was installed
    And user "uma" is notified that model list "1.0.4" was installed
