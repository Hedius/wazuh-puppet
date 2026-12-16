# @summary The package version string for `package { ensure => ... }` and apt pins.
#
# Wazuh 5.0 production packages carry no Debian revision
# (`wazuh-manager_5.0.0_amd64.deb`), so `revision` defaults to none. Give a
# revision when `apt-cache policy <package>` lists one (for example `5.0.0-1`).
#
# @param version
#   Upstream version, for example `5.0.0`.
# @param revision
#   Optional package revision.
# @return [String] `version` or `version-revision`.
function wazuh::package_version(
  String[1] $version,
  Optional[Variant[String[1], Integer]] $revision = undef,
) >> String {
  $revision ? {
    undef   => $version,
    default => "${version}-${revision}",
  }
}
