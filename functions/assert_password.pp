# @summary Fails the catalog when a password breaks the Wazuh 5.0 password rule.
#
# The indexer, manager and dashboard packages refuse a supplied password that
# is not 12 to 64 characters from `A-Z a-z 0-9 . , _ + : @ % ^ = ~ -` with at
# least one upper case letter, one lower case letter, one digit and one symbol.
#
# @param name
#   Name used in the error message (never the value).
# @param value
#   The password, in clear or Sensitive.
# @return [String] The password in clear, for templates that wrap it again.
function wazuh::assert_password(
  String[1] $name,
  Wazuh::Secret $value,
) >> String {
  $clear = $value ? {
    Sensitive => $value.unwrap,
    default   => $value,
  }
  unless $clear =~ Wazuh::Password and $clear =~ /[A-Z]/ and $clear =~ /[a-z]/ and $clear =~ /[0-9]/ and $clear =~ /[.,_+:@%^=~-]/ {
    fail("${name}: Wazuh 5.0 needs 12 to 64 characters from A-Z a-z 0-9 . , _ + : @ % ^ = ~ - with all four classes")
  }
  $clear
}
