using './main.bicep'

param location = 'uksouth'
param prefix = 'TODO-soc'
param appServiceSku = 'B1'
param appServiceTier = 'Basic'
param linuxFxVersion = 'NODE|24-lts'
param socWebhookUrl = ''
param socWebhookToken = ''
