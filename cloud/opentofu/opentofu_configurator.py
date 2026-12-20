import os
import json
import re
from pprint import pprint

from cloud.opentofu.oci_config_builder import OCIConfigBuilder
from cloud.opentofu.aws_config_builder import AWSConfigBuilder
from cloud.opentofu.aws_config_builder_efs import AWSConfigBuilderEfs
from cloud.opentofu.azure_config_builder_v2 import AzureConfigBuilderV2
from cloud.opentofu.gcloud_config_builder import GCloudConfigBuilder
from lib import console_lib


class OpenTofuConfigurator:
    supported_providers = ('aws', 'azure', 'gcloud', 'oci')

    main_tf = {'terraform': {'required_version': '>= 0.14.9'}}
    providers_tf = None
    resources_tf = None

    def __init__(self, ssh_key_path, resources_path, config):
        self.resources_path = resources_path
        self.ssh_key_path = ssh_key_path
        self.config = config

        self.resources_dict = self._initialize_resources_dict()
        self.cloud_name = self.get_cloud_provider_from_resources()

    def _initialize_resources_dict(self):
        with open(self.resources_path) as f:
            return json.load(f)

    def get_cloud_provider_from_resources(self):
        if 'provider' not in self.resources_dict:
            raise Exception(f'No cloud providers found in {self.resources_path}')

        cloud_provider = self.resources_dict['provider']
        if cloud_provider not in self.supported_providers:
            raise Exception(f'Unsupported cloud provider: {cloud_provider}')

        return cloud_provider

    def configure_from_resources_json(self):
        self.build_configuration()
        self.save_configuration_to_json()

    def build_configuration(self):
        config_builder = self.get_config_builder()

        self.main_tf['terraform']['required_providers'] = config_builder.cloud_provider_definition

        self.providers_tf = config_builder.build_providers()
        self.resources_tf = config_builder.build_resources()

    def get_config_builder(self):
        cloud_name = self.resources_dict['provider']

        if cloud_name == 'aws':
            if self.config['tags'] and 'aws-efs' in self.config['tags'].keys():
                return AWSConfigBuilderEfs(self.resources_dict, self.ssh_key_path, self.config)
            return AWSConfigBuilder(self.resources_dict, self.ssh_key_path, self.config)
        elif cloud_name == 'azure':
            return AzureConfigBuilderV2(self.resources_dict, self.ssh_key_path, self.config)
        elif cloud_name == 'gcloud':
            return GCloudConfigBuilder(self.resources_dict, self.ssh_key_path, self.config)
        elif cloud_name == 'oci':
            return OCIConfigBuilder(self.resources_dict, self.ssh_key_path, self.config)
        else:
            raise Exception(f'Could not find any suitable configurator for "{cloud_name}" cloud provider')

    def save_configuration_to_json(self):
        self.__dump_to_json(self.main_tf, 'main.tf.json')
        self.__dump_to_json(self.providers_tf, 'providers.tf.json')
        self.__dump_to_json(self.resources_tf, 'resources.tf.json')

    def __dump_to_json(self, content, file):
        with open(file, 'w') as config_file:
            json.dump(content, config_file, indent=4)

    def print_configuration(self):
        console_lib.print_divider('OpenTofu configuration')
        pprint(self.main_tf)
        pprint(self.providers_tf)
        pprint(self.resources_tf)

    def remove_configuration(self):
        for file in ['main.tf.json', 'resources.tf.json', 'providers.tf.json']:
            if os.path.exists(file):
                os.remove(file)

    def get_aws_username_by_ami_name(self, ami_name):
        for instance in self.resources_dict['instances']:
            if instance['ami'] == ami_name:
                return instance['username']

        raise Exception(f'ERROR: No instance with name "{ami_name}" was found')

    def get_oci_username_by_instance_name(self, tf_resource_name):
        for instance in self.resources_dict['instances']:
            sanitized = instance['name'].replace('.', '-')
            if sanitized in tf_resource_name:
                return instance['username']
        raise Exception(f'ERROR: No OCI instance matching tf resource name "{tf_resource_name}" was found')

    def get_image_type(self, image_name=None):
        """
        Return the image_type from the top-level resource config.
        If it is not declared, fall back to the image name: brew builds name every
        third-party image "rhel-<cloud>-3p-...", so a "3p" token in the name means 3p.
        Defaults to '1p' (first-party).
        """
        declared_image_type = self.resources_dict.get('image_type')
        if declared_image_type:
            return declared_image_type

        if image_name and re.search(r'(^|[^a-z0-9])3p([^a-z0-9]|$)', str(image_name).lower()):
            return '3p'

        return '1p'
