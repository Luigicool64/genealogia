# Genealogia

Application de généalogie composée d'un frontend React et d'une API REST Node.js/Express avec SQLite.

## Prérequis
- Node.js 20+
- npm

## Installation sous Windows (Git Bash)

```bash
npm install
npm run install:all
cp server/.env.example server/.env
```

Modifie ensuite `server/.env` et définis un `JWT_SECRET` long et aléatoire avant toute utilisation réelle.

## Démarrage

Depuis la racine du dépôt :

```bash
npm run dev
```

Frontend : http://localhost:5173  
API : http://localhost:3000/api/v1  
Santé API : http://localhost:3000/api/v1/health

Pour compiler le frontend :

```bash
npm run build --prefix client
```

## Structure
- `server/` : API Express, base SQLite et schéma
- `client/` : application React
- `docs/API.md` : documentation des routes API

La base SQLite est créée automatiquement dans `server/data/genealogia.sqlite` au premier démarrage.

## Sécurité
- Mots de passe hachés avec bcrypt.
- Sessions API signées par JWT.
- Accès aux arbres limité à leur propriétaire dans cette première version.
- Ne jamais publier le fichier `.env` ni la base de données contenant des données personnelles.

Aucune CI/CD GitHub Actions n'est configurée.
