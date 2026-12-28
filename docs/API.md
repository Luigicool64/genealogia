# API Genealogia — v1

Base URL: `/api/v1`. Toutes les réponses sont en JSON, sauf les réponses HTTP 204.
Les routes protégées exigent `Authorization: Bearer <token>`.

## Santé
- `GET /health`

## Authentification
- `POST /auth/register` — `{ "email", "password", "displayName" }` (mot de passe de 10 caractères minimum)
- `POST /auth/login` — `{ "email", "password" }`
- `GET /me` — session courante

## Arbres
- `GET /trees`
- `POST /trees` — `{ "name", "description?", "visibility?": "private|shared|public" }`

## Personnes
- `GET /trees/:treeId/people`
- `POST /trees/:treeId/people` — `first_name` et `last_name` obligatoires; champs optionnels: `birth_date`, `birth_place`, `death_date`, `death_place`, `gender`, `biography`, `photo_url`
- `PUT /trees/:treeId/people/:personId`
- `DELETE /trees/:treeId/people/:personId`

## Relations familiales
- `GET /trees/:treeId/relationships`
- `POST /trees/:treeId/relationships` — `{ "person_id", "related_person_id", "relationship_type": "parent|spouse", "start_date?", "end_date?", "notes?" }`
- Pour `parent`, person_id désigne le parent et related_person_id l'enfant. Une union est enregistrée avec le type `spouse`.

## Sources
- `GET /trees/:treeId/sources`
- `POST /trees/:treeId/sources` — `{ "title", "person_id?", "source_type?", "repository?", "url?", "reference?", "notes?" }`

## Codes HTTP
- 200 succès, 201 création, 204 suppression
- 400 données invalides, 401 authentification invalide, 404 ressource inaccessible/introuvable, 409 email déjà utilisé, 500 erreur serveur

Chaque accès aux données d'un arbre est limité à son propriétaire dans cette première version.
