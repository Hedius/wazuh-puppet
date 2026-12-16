# @summary Renders a `local.env` file of the Wazuh 5.0 packages.
#
# One `KEY=value` line per entry whose value is set. Values are written as
# they are: the packages read the file line by line and the password alphabet
# has no quote, space or `#`.
#
# @param values
#   Map of variable name to value; undef values are left out.
# @return [String] The file content, empty when nothing is set.
function wazuh::env_file(
  Hash[String[1], Any] $values,
) >> String {
  $lines = $values.filter |$k, $v| { $v != undef and $v != '' }.map |$k, $v| {
    $clear = $v ? {
      Sensitive => $v.unwrap,
      default   => $v,
    }
    "${k}=${clear}\n"
  }
  $lines.join('')
}
