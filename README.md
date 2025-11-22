# Patient Health Record Vault

## Overview

A secure, decentralized blockchain-based system for managing patient medical records with granular access control. This platform enables patients to maintain ownership of their health data while granting time-bound, permission-based access to healthcare providers.

## System Architecture

The Patient Health Record Vault consists of two core smart contracts that work together to provide a comprehensive health data management solution:

### 1. Record Registry
The record registry contract serves as the primary storage layer for encrypted health records. It maintains a secure ledger of all patient medical data with the following capabilities:

- **Encrypted Storage**: Medical records are stored in encrypted format on-chain
- **Record Versioning**: Track multiple versions of records with timestamps
- **Metadata Management**: Store record type, creation date, and update history
- **Patient Ownership**: Each record is cryptographically linked to its patient owner
- **Immutable Audit Trail**: All record modifications are permanently logged

### 2. Access Control
The access control contract manages the authorization framework that determines who can view patient records and under what conditions:

- **Permission Management**: Patients grant explicit access to healthcare providers
- **Time-Bound Access**: Access permissions can be set with expiration dates
- **Role-Based Access**: Different access levels for doctors, nurses, and administrators
- **Revocation Support**: Patients can revoke access at any time
- **Access Logging**: All access attempts are recorded for audit purposes

## Key Features

### For Patients
- **Data Sovereignty**: Maintain complete control over your medical records
- **Selective Sharing**: Choose exactly which providers can access your data
- **Transparency**: View complete history of who accessed your records and when
- **Portability**: Access your records from any authorized healthcare facility

### For Healthcare Providers
- **Instant Access**: Retrieve authorized patient records in real-time
- **Compliance**: Built-in audit trails for regulatory compliance
- **Emergency Access**: Special provisions for emergency medical situations
- **Interoperability**: Standardized data format across different healthcare systems

### Security Features
- **Blockchain Immutability**: Records cannot be tampered with or deleted
- **Encryption**: All sensitive data is encrypted before storage
- **Decentralized**: No single point of failure or control
- **Access Control**: Multi-layered permission system prevents unauthorized access

## Use Cases

1. **Primary Care Management**: Patients share records with their primary care physician
2. **Specialist Consultations**: Temporary access grants for specialist appointments
3. **Emergency Situations**: Emergency override mechanisms for critical care
4. **Second Opinions**: Easy sharing of records with multiple healthcare providers
5. **Research Participation**: Controlled data sharing for medical research studies
6. **Insurance Claims**: Verified records for insurance processing
7. **Care Coordination**: Multiple providers can access synchronized patient data

## Technical Specifications

- **Blockchain**: Stacks blockchain with Clarity smart contracts
- **Data Storage**: On-chain encrypted records with off-chain backup options
- **Access Protocol**: Permission-based access with time-lock mechanisms
- **Compliance**: HIPAA-compliant architecture design

## Benefits

### Privacy & Security
- Patient data remains encrypted and under patient control
- Blockchain provides tamper-proof audit trails
- Decentralized architecture eliminates single points of failure

### Efficiency
- Instant record sharing eliminates delays in care
- Reduces administrative burden of record requests
- Streamlines coordination between multiple providers

### Cost Reduction
- Eliminates duplicate tests and procedures
- Reduces administrative costs for record management
- Minimizes paper-based record systems

### Patient Empowerment
- Patients have visibility into all data access
- Easy record portability between providers
- Control over personal health information

## Getting Started

### Prerequisites
- Clarinet CLI installed
- Stacks wallet for deployment
- Node.js for testing environment

### Installation
```bash
# Clone the repository
git clone https://github.com/Nnennaanya/patient-health-record-vault.git

# Navigate to project directory
cd patient-health-record-vault

# Install dependencies
npm install

# Run tests
clarinet test

# Check contract syntax
clarinet check
```

## Development

### Contract Structure
```
contracts/
├── record-registry.clar      # Health record storage contract
└── access-control.clar        # Permission management contract
```

### Testing
The project includes comprehensive test suites for both contracts. Run tests using:
```bash
clarinet test
```

## Deployment

Deploy to Stacks testnet:
```bash
clarinet deploy --testnet
```

Deploy to mainnet:
```bash
clarinet deploy --mainnet
```

## Future Enhancements

- Integration with EHR systems (Epic, Cerner, etc.)
- Mobile application for patient access
- AI-powered health insights
- Cross-chain interoperability
- Telemedicine integration
- Automated insurance claim processing
- Research data marketplace

## Contributing

We welcome contributions! Please see our contributing guidelines for more details.

## License

MIT License - see LICENSE file for details

## Support

For questions or support, please open an issue in the GitHub repository.

## Compliance

This system is designed with HIPAA compliance in mind. Organizations implementing this solution should ensure proper security controls and compliance measures are in place according to their jurisdiction's regulations.
