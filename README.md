# Argos - Cybersecurity Scanning Platform

Argos est une plateforme de cybersécurité légère et accessible, conçue pour aider les PME et organisations à évaluer rapidement leur exposition sur Internet.

## Architecture

Ce projet suit les principes de Clean Architecture avec une séparation claire des responsabilités :

- **Domain Layer** : Entités métier, services de domaine et interfaces
- **Application Layer** : Use cases, DTOs et interfaces applicatives
- **Infrastructure Layer** : Implémentations concrètes des scanners et adapters
- **Presentation Layer** : API et interfaces utilisateur

## Fonctionnalités

### Scanners Implémentés

1. **DNS Scanner** : Analyse des enregistrements DNS, vérification SPF/DKIM/DMARC
2. **SSL/TLS Scanner** : Validation des certificats, test des protocoles et ciphers
3. **Port Scanner** : Scan des ports et identification des services (utilise nmap)
4. **Web Scanner** : Analyse des headers de sécurité et détection de vulnérabilités

### Système de Scoring

- Score global pondéré (0-100)
- Pondération configurable par type de scan
- Analyse des tendances et recommandations
- Support des frameworks de conformité

## Installation

### Prérequis

- Python 3.11+
- Docker et Docker Compose
- nmap (pour le port scanner)
- PostgreSQL (optionnel, pour la persistance)

### Installation avec Docker

```bash
# Cloner le repository
git clone <repository-url>
cd Argos

# Construire et démarrer les services
docker-compose up --build

# Vérifier le statut des scanners
docker-compose exec argos-scanner python -m src.argos.main status
```

### Installation locale

```bash
# Installer les dépendances
pip install -r requirements.txt

# Installer nmap (Ubuntu/Debian)
sudo apt-get install nmap

# Vérifier le statut des scanners
python -m src.argos.main status
```

## Utilisation

### API Python

```python
from src.argos.main import ArgosScannerAPI
import asyncio

async def main():
    api = ArgosScannerAPI()
    
    # Scanner un domaine complet
    result = await api.scan_domain("example.com")
    print(f"Score global: {result['overall_score']}")
    
    # Scanner sélectif
    result = await api.scan_domain("example.com", ["dns", "ssl_tls"])
    
    # Vérifier le statut des scanners
    status = await api.get_scanner_status()

asyncio.run(main())
```

### Interface en ligne de commande

```bash
# Scanner un domaine
python -m src.argos.main scan example.com

# Scanner avec types spécifiques
python -m src.argos.main scan example.com dns ssl_tls

# Vérifier le statut des scanners
python -m src.argos.main status

# Tester un scanner spécifique
python -m src.argos.main test dns
```

### Intégration avec .NET

Le scanner Python peut être appelé depuis le backend .NET via :

1. **Process API** : Exécution directe du processus Python
2. **HTTP API** : Service web Python (à implémenter)
3. **Message Queue** : Via Azure Service Bus ou RabbitMQ

Exemple d'intégration .NET :

```csharp
public async Task<ScanResult> ScanDomainAsync(string domain)
{
    var process = new Process
    {
        StartInfo = new ProcessStartInfo
        {
            FileName = "python",
            Arguments = $"-m src.argos.main scan {domain}",
            RedirectStandardOutput = true,
            UseShellExecute = false
        }
    };
    
    process.Start();
    var output = await process.StandardOutput.ReadToEndAsync();
    await process.WaitForExitAsync();
    
    return JsonSerializer.Deserialize<ScanResult>(output);
}
```

## Configuration

### Variables d'environnement

```bash
# Configuration de la base de données
ARGOS_DB_HOST=localhost
ARGOS_DB_PORT=5432
ARGOS_DB_NAME=argos
ARGOS_DB_USER=argos
ARGOS_DB_PASSWORD=password

# Configuration des scanners
ARGOS_SCANNER_TIMEOUT=30
ARGOS_SCANNER_MAX_CONCURRENT=5

# Configuration du scoring
ARGOS_SCORING_DNS_WEIGHT=0.20
ARGOS_SCORING_SSL_WEIGHT=0.30
ARGOS_SCORING_PORTS_WEIGHT=0.30
ARGOS_SCORING_WEB_WEIGHT=0.20

# Configuration générale
ARGOS_DEBUG=false
ARGOS_ENVIRONMENT=production
```

### Fichier de configuration

Créer `config/argos.json` :

```json
{
  "database": {
    "host": "localhost",
    "port": 5432,
    "database": "argos",
    "username": "argos",
    "password": "password"
  },
  "scanner": {
    "timeout": 30,
    "max_concurrent_scans": 5
  },
  "scoring": {
    "dns_weight": 0.20,
    "ssl_tls_weight": 0.30,
    "ports_weight": 0.30,
    "web_weight": 0.20
  },
  "debug": false,
  "environment": "production"
}
```

## Structure du Projet

```
src/argos/
├── domain/                 # Couche domaine
│   ├── entities/          # Entités métier
│   ├── value_objects/     # Objets de valeur
│   ├── repositories/      # Interfaces des repositories
│   └── services/          # Services de domaine
├── application/           # Couche application
│   ├── use_cases/        # Use cases
│   ├── interfaces/       # Interfaces applicatives
│   └── dto/             # Data Transfer Objects
├── infrastructure/       # Couche infrastructure
│   ├── scanners/        # Implémentations des scanners
│   ├── config/          # Configuration
│   └── database/        # Implémentations base de données
└── presentation/        # Couche présentation
    ├── api/            # API REST
    └── cli/            # Interface ligne de commande
```

## Tests

```bash
# Installer les dépendances de développement
pip install -r requirements-dev.txt

# Exécuter les tests
pytest tests/

# Tests avec couverture
pytest --cov=src tests/

# Tests d'intégration
pytest tests/integration/
```

## Développement

### Ajout d'un nouveau scanner

1. Créer l'interface dans `domain/repositories/scanner_interfaces.py`
2. Implémenter le scanner dans `infrastructure/scanners/`
3. Ajouter le scanner à l'orchestrateur
4. Créer les tests correspondants

### Ajout d'un nouveau use case

1. Créer le use case dans `application/use_cases/`
2. Définir les DTOs nécessaires
3. Implémenter les interfaces applicatives
4. Créer les tests

## Déploiement

### Docker

```bash
# Construire l'image
docker build -t argos-scanner .

# Exécuter le conteneur
docker run -d --name argos-scanner argos-scanner
```

### Kubernetes

```bash
# Appliquer les manifests
kubectl apply -f k8s/

# Vérifier le déploiement
kubectl get pods -l app=argos-scanner
```

## Monitoring et Observabilité

- Logs structurés avec timestamps
- Métriques de performance des scanners
- Health checks intégrés
- Support Prometheus (à implémenter)

## Sécurité

- Validation des entrées
- Rate limiting
- Logs d'audit
- Respect des bonnes pratiques de sécurité

## Contribution

1. Fork le projet
2. Créer une branche feature
3. Implémenter les changements
4. Ajouter les tests
5. Soumettre une pull request

## Licence

Ce projet est sous licence MIT. Voir le fichier LICENSE pour plus de détails.

## Support

Pour toute question ou problème, créer une issue sur GitHub ou contacter l'équipe de développement.
