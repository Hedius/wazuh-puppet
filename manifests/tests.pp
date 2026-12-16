node 'default-centos-7' {
  class { 'wazuh::manager':
    cluster_key => 'abcdefghijklmnopqrstuvwxyz012345',
  }
}
