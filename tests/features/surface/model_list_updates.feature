Feature: Model list updates
  The appliance checks Affinidi Well for a newer model list. It tells catalog editors and waits for one of them to install it, unless model list updates are automatic.

  Scenario: A newer model list waits for a catalog editor
    Given Affinidi Well publishes model lists for the appliance
    And administrator "ada" has signed in
    When Affinidi Well publishes model list "1.0.4" adding model "gpt-5-mini"
    Then administrator "ada" is notified that model list "1.0.4" is available
    And model list "1.0.4" waits to be installed without model "gpt-5-mini"

  Scenario: A newer model list installs itself
    Given Affinidi Well publishes model lists for the appliance
    And administrator "ada" has signed in
    And poweruser "pat" has signed in
    And user "uma" has signed in
    And model list updates are automatic
    When Affinidi Well publishes model list "1.0.4" adding model "gpt-5-mini"
    Then model list "1.0.4" is installed with model "gpt-5-mini"
    And administrator "ada" is notified that model list "1.0.4" was installed
    And poweruser "pat" is notified that model list "1.0.4" was installed
    And user "uma" is notified that model list "1.0.4" was installed

  Scenario: Switching to automatic updates installs the waiting model list
    Given Affinidi Well publishes model lists for the appliance
    And model list "1.0.4" adding model "gpt-5-mini" waits to be installed
    When model list updates are switched to automatic
    Then model list "1.0.4" is installed with model "gpt-5-mini"

  Scenario: Automatic model list updates stay on after a restart
    Given Affinidi Well publishes model lists for the appliance
    And model list updates are automatic
    And the appliance has restarted
    When Affinidi Well publishes model list "1.0.4" adding model "gpt-5-mini"
    Then model list "1.0.4" is installed with model "gpt-5-mini"

  Scenario: A model list installs without a new provider whose address the appliance refuses
    Given Affinidi Well publishes model lists for the appliance
    And model list updates are automatic
    When Affinidi Well publishes model list "1.0.4" adding model "gpt-5-mini" and new provider "intranet-llm" at an internal address
    Then model list "1.0.4" is installed with model "gpt-5-mini"
    And the appliance has no built-in provider "intranet-llm"
