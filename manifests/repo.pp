# Copyright (C) 2015, Wazuh Inc.
# @summary Wazuh package repository.
#
# Wazuh 5.x packages are published under `production/5.x`. Keep `4.x` on hosts
# whose agents still run 4.14 (apt pins in the component classes pick the exact
# version from either).
#
# @param major
#   Repository line, `5.x` or `4.x`.
class wazuh::repo (
  Enum['4.x', '5.x'] $major = '5.x',
) {
  $base = $major ? {
    '5.x'   => 'https://packages.wazuh.com/production/5.x',
    default => 'https://packages.wazuh.com/4.x',
  }
  $gpgkey = 'https://packages.wazuh.com/key/GPG-KEY-WAZUH'

  case $facts['os']['family'] {
    'Debian': {
      include apt

      apt::keyring { 'wazuh.asc':
        source => $gpgkey,
      }

      apt::source { 'wazuh':
        comment  => "Wazuh ${major} repository",
        location => "${base}/apt/",
        release  => 'stable',
        repos    => 'main',
        include  => {
          'src' => false,
          'deb' => true,
        },
        keyring  => '/etc/apt/keyrings/wazuh.asc',
        require  => Apt::Keyring['wazuh.asc'],
      }

      Class['apt::update'] -> Package <| tag == 'wazuh::agent'
        or tag == 'wazuh::manager'
        or tag == 'wazuh::indexer'
        or tag == 'wazuh::dashboard' |>
    }
    'RedHat': {
      yumrepo { 'wazuh':
        descr    => "Wazuh ${major} repository",
        enabled  => true,
        gpgcheck => 1,
        gpgkey   => $gpgkey,
        baseurl  => "${base}/yum/",
      }
    }
    default: { fail('This Wazuh module has not been tested on your operating system') }
  }

  # Make sure the repository is configured before any Wazuh component package is
  # installed, whatever the order in which the classes are declared. Scoped by
  # class tag: tagging by 'wazuh' or 'repo' would also match the packages
  # declared in this class and create a dependency cycle.
  Class['wazuh::repo'] -> Package <| tag == 'wazuh::agent'
    or tag == 'wazuh::manager'
    or tag == 'wazuh::indexer'
    or tag == 'wazuh::dashboard' |>
}
