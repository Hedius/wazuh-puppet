# @summary `<content>` entries of the open-scap wodle, keyed by the content file.
type Wazuh::Openscap_content = Hash[String[1], Struct[{
  type               => Enum['xccdf', 'oval'],
  Optional[profiles] => Array[String[1]],
}]]
