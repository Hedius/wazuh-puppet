# @summary Escapes the characters XML text may not hold as they are.
#
# @param text
#   Raw text.
# @return [String] The text with `&`, `<` and `>` escaped.
function wazuh::xml_escape(
  String $text,
) >> String {
  $text.regsubst('&', '&amp;', 'G').regsubst('<', '&lt;', 'G').regsubst('>', '&gt;', 'G')
}
