# Copyright (C) 2015, Wazuh Inc.
# @summary Places a certificate or key for a Wazuh 5.0 package before it is installed.
#
# @api private
#
# The packages use a pair they find in place instead of minting their own CA,
# and then give it to `root` with the group of their service. This define
# therefore manages the owner and the mode only, never the group, so it does
# not fight the package once the service account exists.
#
# @param content
#   PEM content. A Sensitive value is written without a diff.
# @param mode
#   File mode, as the deployment guide places it.
# @param package
#   Title of the package resource the file must precede.
# @param service
#   Title of the service resource restarted when the file changes.
# @param path
#   Absolute path of the file.
define wazuh::tls_file (
  Variant[String[1], Sensitive[String[1]]] $content,
  Stdlib::Filemode $mode,
  String[1] $package,
  String[1] $service,
  Stdlib::Absolutepath $path = $title,
) {
  assert_private()

  $secret = $content =~ Sensitive

  file { $path:
    ensure    => file,
    owner     => 'root',
    mode      => $mode,
    content   => $content,
    show_diff => !$secret,
    before    => Package[$package],
    notify    => Service[$service],
  }
}
