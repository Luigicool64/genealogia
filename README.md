# Genealogia

Application de généalogie composée d'un frontend React et d'une API REST Node.js/Express avec SQLite.

## Prérequis
- Node.js 20+
- npm

## Installation
```bash
npm install
npm run install:all
npm run dev
```

API: http://localhost:3000/api/v1  
Santé: http://localhost:3000/api/v1/health

## Structure
- `server/`: API Express, base SQLite et migrations
- `client/`: application React

Aucune CI/CD GitHub Actions n'est configurée.
