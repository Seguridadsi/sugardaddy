// Sugardaddy Community en una VM de Azure: el botón «Deploy to Azure» del README.
// Se compila a azuredeploy.json con: az bicep build -f main.bicep --outfile azuredeploy.json
// La VM instala la última Community firmada con la extensión CustomScript (instalar.sh): si la
// instalación falla, el despliegue falla en el portal con el motivo.

@description('Your company name, as the console will show it.')
param companyName string

@description('Public IP (or CIDR) allowed to SSH into the machine, e.g. 203.0.113.7. Find yours at https://ifconfig.me')
param adminSourceAddress string

@description('Your SSH public key (ssh-ed25519 or ssh-rsa).')
param sshPublicKey string

@description('Linux user for SSH.')
param adminUsername string = 'sugardaddy'

@description('Name of the machine and prefix of its resources. Change it to deploy more than one in the same resource group.')
@maxLength(40)
param vmName string = 'sugardaddy'

@description('Machine size (2 vCPUs, 4 GB or more). If one is not available in your region or quota, pick another.')
@allowed([
  'Standard_B2s'
  'Standard_B2s_v2'
  'Standard_B2as_v2'
  'Standard_D2s_v5'
  'Standard_D2as_v5'
  'Standard_D2s_v6'
])
param vmSize string = 'Standard_B2s'

param location string = resourceGroup().location

var nombre = toLower(vmName)
var etiquetaDns = toLower('${take(nombre, 40)}-${uniqueString(resourceGroup().id, nombre)}')
var fqdn = '${etiquetaDns}.${location}.cloudapp.azure.com'
var empresa = replace(replace(companyName, '\'', ''), '\\', '')
var instalador = replace(replace(loadTextContent('instalar.sh'), '__EMPRESA__', empresa), '__DOMINIO__', fqdn)

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${nombre}-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'ssh-admin'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: adminSourceAddress
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
      {
        name: 'ssh-nobody-else'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Deny'
          protocol: 'Tcp'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
      {
        // Las trampas eligen sus puertos desde la consola: todo lo demás llega a la máquina.
        name: 'decoys-and-console'
        properties: {
          priority: 200
          direction: 'Inbound'
          access: 'Allow'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${nombre}-vnet'
  location: location
  properties: {
    addressSpace: { addressPrefixes: ['10.70.0.0/24'] }
    subnets: [
      {
        name: 'default'
        properties: {
          addressPrefix: '10.70.0.0/24'
          networkSecurityGroup: { id: nsg.id }
        }
      }
    ]
  }
}

resource ip 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: '${nombre}-ip'
  location: location
  sku: { name: 'Standard' }
  properties: {
    publicIPAllocationMethod: 'Static'
    dnsSettings: { domainNameLabel: etiquetaDns }
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${nombre}-nic'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: { id: vnet.properties.subnets[0].id }
          privateIPAllocationMethod: 'Dynamic'
          publicIPAddress: { id: ip.id }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: nombre
  location: location
  properties: {
    hardwareProfile: { vmSize: vmSize }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        diskSizeGB: 64
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
    }
    osProfile: {
      computerName: nombre
      adminUsername: adminUsername
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        }
      }
    }
    networkProfile: { networkInterfaces: [{ id: nic.id }] }
    // Boot diagnostics → Serial log, por si la máquina no arranca.
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

resource instalar 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = {
  parent: vm
  name: 'install-sugardaddy'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Extensions'
    type: 'CustomScript'
    typeHandlerVersion: '2.1'
    autoUpgradeMinorVersion: true
    // La extensión ejecuta el script con /bin/sh: este solo deja instalar.sh y lo lanza con bash.
    protectedSettings: {
      script: base64('echo ${base64(instalador)} | base64 -d > /root/sugardaddy-instalar.sh && exec bash /root/sugardaddy-instalar.sh')
    }
  }
}

output consoleUrl string = 'https://${fqdn}'
output ssh string = 'ssh ${adminUsername}@${fqdn}'
output firstSignIn string = 'ssh ${adminUsername}@${fqdn} sudo grep -A12 "SAVE THIS" /var/log/sugardaddy-install.log'
