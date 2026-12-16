require 'spec_helper'
describe 'wazuh::manager' do
  supported_os = [
    { 'operatingsystem' => 'Debian', 'operatingsystemrelease' => ['12'] },
    { 'operatingsystem' => 'Ubuntu', 'operatingsystemrelease' => ['24.04'] },
  ]

  on_supported_os(supported_os: supported_os).each do |os, facts|
    context "on #{os}" do
      let(:facts) do
        facts.merge(concat_basedir: '/dummy')
      end
      # The module uses apt::pin and expects the apt class to be declared elsewhere.
      let(:pre_condition) { 'include apt' }

      context 'with defaults for all parameters' do
        it do
          expect { is_expected.to compile.with_all_deps }.to raise_error(%r{cluster_key})
        end
      end

      context 'with a cluster key' do
        let(:params) do
          {
            cluster_key: 'abcdefghijklmnopqrstuvwxyz012345',
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_package('wazuh-manager').with_ensure('5.0.0') }
        it { is_expected.to contain_file('/etc/wazuh-manager/wazuh-manager.conf').with_validate_cmd(%r{wazuh-manager-conf}) }
        it { is_expected.to contain_service('wazuh-manager').with_ensure('running').with_enable(true) }
        it { is_expected.not_to contain_file('/etc/wazuh-manager/authd.pass') }
      end

      context 'with an invalid cluster key' do
        let(:params) do
          {
            cluster_key: 'too-short',
          }
        end

        it { is_expected.to compile.and_raise_error(%r{cluster_key}) }
      end
    end
  end
end
