# @summary Serializes a hash into the strict XML of `wazuh-manager.conf`.
#
# Rules, as the 5.0 schema reads them:
# * Booleans become `yes` / `no`.
# * Hashes become nested elements.
# * Arrays under `hosts`, `nodes` and `certificate_authorities` become one
#   child element each (`host`, `node`, `ca`); any other array is written as a
#   comma-separated list (`<protocol>tcp,udp</protocol>`).
# * Undef values are left out, so callers can pass optional settings as they are.
# * The two attribute forms of the format:
#   * `backup` holds one hash per database: `{ 'global' => { ... } }` becomes
#     `<backup database="global">...</backup>`.
#   * A hash with a `value` key and only scalars becomes an element with
#     attributes: `{ 'enabled' => true, 'value' => '1h' }` under
#     `disconnected_time` becomes `<disconnected_time enabled="yes">1h</disconnected_time>`.
#
# @param data
#   The section hash.
# @param indent
#   Current indentation in spaces.
# @return [String] The XML fragment.
function wazuh::manager_xml(
  Hash $data,
  Integer $indent = 2,
) >> String {
  $pad = sprintf("%-${indent}s", '')
  $items = {
    'hosts'                   => 'host',
    'nodes'                   => 'node',
    'certificate_authorities' => 'ca',
  }
  $data.filter |$k, $v| { $v != undef }.map |$k, $v| {
    case $v {
      Hash: {
        if $k == 'backup' {
          $v.filter |$db, $cfg| { $cfg != undef }.map |$db, $cfg| {
            "${pad}<${k} database=\"${wazuh::xml_escape($db)}\">\n${wazuh::manager_xml($cfg, $indent + 2)}${pad}</${k}>\n"
          }.join('')
        } elsif 'value' in $v and $v.all |$_a, $x| { $x =~ Scalar or $x == undef } {
          $attrs = $v.filter |$a, $x| { $a != 'value' and $x != undef }.map |$a, $x| { " ${a}=\"${wazuh::xml_escape(String($x ? { true => 'yes', false => 'no', default => $x }))}\"" }.join('')
          "${pad}<${k}${attrs}>${wazuh::xml_escape(String($v['value'] ? { true => 'yes', false => 'no', default => $v['value'] }))}</${k}>\n"
        } else {
          "${pad}<${k}>\n${wazuh::manager_xml($v, $indent + 2)}${pad}</${k}>\n"
        }
      }
      Array: {
        if $k in $items {
          $inner = $v.map |$i| { "${pad}  <${items[$k]}>${wazuh::xml_escape(String($i))}</${items[$k]}>\n" }.join('')
          "${pad}<${k}>\n${inner}${pad}</${k}>\n"
        } else {
          "${pad}<${k}>${wazuh::xml_escape($v.map |$i| { String($i) }.join(','))}</${k}>\n"
        }
      }
      Boolean: {
        $b = $v ? { true => 'yes', default => 'no' }
        "${pad}<${k}>${b}</${k}>\n"
      }
      default: {
        "${pad}<${k}>${wazuh::xml_escape(String($v))}</${k}>\n"
      }
    }
  }.join('')
}
