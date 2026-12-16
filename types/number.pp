# @summary A whole number, given as an Integer or as a string of digits.
type Wazuh::Number = Variant[Integer, Pattern[/\A-?[0-9]+\z/]]
