import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '../data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(path.join(dataDir, 'genealogia.sqlite'));
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS trees (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT DEFAULT '',
  visibility TEXT NOT NULL DEFAULT 'private' CHECK(visibility IN ('private','shared','public')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS people (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  first_name TEXT NOT NULL,
  last_name TEXT NOT NULL,
  birth_date TEXT,
  birth_place TEXT,
  death_date TEXT,
  death_place TEXT,
  gender TEXT CHECK(gender IN ('male','female','other','unknown')),
  biography TEXT DEFAULT '',
  photo_url TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS relationships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  related_person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  relationship_type TEXT NOT NULL CHECK(relationship_type IN ('parent','spouse')),
  start_date TEXT,
  end_date TEXT,
  notes TEXT DEFAULT '',
  CHECK(person_id <> related_person_id),
  UNIQUE(person_id, related_person_id, relationship_type)
);
CREATE TABLE IF NOT EXISTS sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER REFERENCES people(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  source_type TEXT DEFAULT 'other',
  repository TEXT,
  url TEXT,
  reference TEXT,
  notes TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS media (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER REFERENCES people(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  media_type TEXT NOT NULL DEFAULT 'document',
  file_url TEXT NOT NULL,
  description TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_people_tree ON people(tree_id);
CREATE INDEX IF NOT EXISTS idx_relationships_person ON relationships(person_id);
CREATE INDEX IF NOT EXISTS idx_relationships_related ON relationships(related_person_id);
CREATE TABLE IF NOT EXISTS person_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  event_date TEXT,
  event_place TEXT,
  description TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_person_events_person ON person_events(person_id);
CREATE INDEX IF NOT EXISTS idx_sources_person ON sources(person_id);
CREATE TABLE IF NOT EXISTS family_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  event_date TEXT,
  event_place TEXT,
  description TEXT DEFAULT '',
  source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS family_event_people (
  event_id INTEGER NOT NULL REFERENCES family_events(id) ON DELETE CASCADE,
  person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'participant',
  PRIMARY KEY(event_id, person_id)
);
CREATE INDEX IF NOT EXISTS idx_family_events_tree ON family_events(tree_id,event_date);
CREATE INDEX IF NOT EXISTS idx_family_event_people_person ON family_event_people(person_id);
CREATE TABLE IF NOT EXISTS archive_documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER REFERENCES people(id) ON DELETE SET NULL,
  family_event_id INTEGER REFERENCES family_events(id) ON DELETE SET NULL,
  source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  original_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  stored_name TEXT NOT NULL UNIQUE,
  file_size INTEGER NOT NULL,
  description TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_archive_documents_tree ON archive_documents(tree_id,created_at);
CREATE INDEX IF NOT EXISTS idx_archive_documents_person ON archive_documents(person_id);
CREATE INDEX IF NOT EXISTS idx_archive_documents_event ON archive_documents(family_event_id);


`);


const archiveDocumentColumns = new Set(db.prepare('PRAGMA table_info(archive_documents)').all().map(column=>column.name));
if (!archiveDocumentColumns.has('is_portrait')) db.exec('ALTER TABLE archive_documents ADD COLUMN is_portrait INTEGER NOT NULL DEFAULT 0');

const sourceColumns = new Set(db.prepare('PRAGMA table_info(sources)').all().map(column=>column.name));
for (const [name,definition] of [
  ['author','TEXT'],
  ['publication_title','TEXT'],
  ['publication_date','TEXT'],
  ['accessed_date','TEXT'],
  ['confidence','TEXT NOT NULL DEFAULT \'à vérifier\'']
]) {
  if (!sourceColumns.has(name)) db.exec('ALTER TABLE sources ADD COLUMN '+name+' '+definition);
}

db.exec(`CREATE TABLE IF NOT EXISTS source_citations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  person_event_id INTEGER REFERENCES person_events(id) ON DELETE SET NULL,
  family_event_id INTEGER REFERENCES family_events(id) ON DELETE SET NULL,
  source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
  claim_label TEXT NOT NULL,
  claim_value TEXT DEFAULT '',
  evidence_type TEXT NOT NULL DEFAULT 'primaire' CHECK(evidence_type IN ('primaire','secondaire','indirecte')),
  verification_status TEXT NOT NULL DEFAULT 'à vérifier' CHECK(verification_status IN ('à vérifier','corroborée','contradictoire','rejetée')),
  notes TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_source_citations_person ON source_citations(tree_id,person_id);
CREATE INDEX IF NOT EXISTS idx_source_citations_source ON source_citations(source_id);
CREATE INDEX IF NOT EXISTS idx_source_citations_family_event ON source_citations(family_event_id);\n`);
db.exec(`CREATE TABLE IF NOT EXISTS genealogy_anomaly_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved','dismissed')),
  notes TEXT DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tree_id,fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_anomaly_reviews_tree ON genealogy_anomaly_reviews(tree_id,status);\n`);


db.exec(`CREATE TABLE IF NOT EXISTS person_change_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  changed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  changed_fields TEXT NOT NULL,
  before_data TEXT NOT NULL,
  after_data TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_person_change_history_person ON person_change_history(tree_id,person_id,created_at);
`);

db.exec(`
CREATE TABLE IF NOT EXISTS place_coordinates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  place_name TEXT NOT NULL,
  latitude REAL NOT NULL,
  longitude REAL NOT NULL,
  display_name TEXT DEFAULT '',
  geocoding_source TEXT NOT NULL DEFAULT 'manual',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tree_id,place_name COLLATE NOCASE),
  CHECK(latitude >= -90 AND latitude <= 90),
  CHECK(longitude >= -180 AND longitude <= 180)
);
CREATE INDEX IF NOT EXISTS idx_place_coordinates_tree ON place_coordinates(tree_id);
`);

db.exec(`
CREATE TABLE IF NOT EXISTS historical_places (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  place_name TEXT NOT NULL,
  place_type TEXT NOT NULL DEFAULT 'commune',
  country TEXT NOT NULL DEFAULT '',
  parent_place_id INTEGER REFERENCES historical_places(id) ON DELETE SET NULL,
  alternate_names TEXT NOT NULL DEFAULT '',
  valid_from TEXT DEFAULT NULL,
  valid_to TEXT DEFAULT NULL,
  notes TEXT NOT NULL DEFAULT '',
  source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tree_id,place_name COLLATE NOCASE),
  CHECK(place_type IN ('country','region','department','commune','parish','locality','other'))
);
CREATE INDEX IF NOT EXISTS idx_historical_places_tree ON historical_places(tree_id);
CREATE INDEX IF NOT EXISTS idx_historical_places_parent ON historical_places(parent_place_id);
`);

db.exec(`
CREATE TABLE IF NOT EXISTS historical_place_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tree_id INTEGER NOT NULL REFERENCES trees(id) ON DELETE CASCADE,
  from_place_id INTEGER NOT NULL REFERENCES historical_places(id) ON DELETE CASCADE,
  to_place_id INTEGER NOT NULL REFERENCES historical_places(id) ON DELETE CASCADE,
  change_type TEXT NOT NULL DEFAULT 'renamed',
  effective_date TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(change_type IN ('creation','abolition','merger','split','renamed','department_change','boundary_change')),
  CHECK(from_place_id <> to_place_id)
);
CREATE INDEX IF NOT EXISTS idx_historical_place_changes_tree_date ON historical_place_changes(tree_id,effective_date);
CREATE INDEX IF NOT EXISTS idx_historical_place_changes_from ON historical_place_changes(from_place_id);
CREATE INDEX IF NOT EXISTS idx_historical_place_changes_to ON historical_place_changes(to_place_id);
`);


const personColumns=new Set(db.prepare('PRAGMA table_info(people)').all().map(column=>column.name));
if(!personColumns.has('second_name'))db.exec("ALTER TABLE people ADD COLUMN second_name TEXT NOT NULL DEFAULT ''");
if(!personColumns.has('third_name'))db.exec("ALTER TABLE people ADD COLUMN third_name TEXT NOT NULL DEFAULT ''");
if(!personColumns.has('marital_name'))db.exec("ALTER TABLE people ADD COLUMN marital_name TEXT NOT NULL DEFAULT ''");
const historicalPlaceColumns=new Set(db.prepare('PRAGMA table_info(historical_places)').all().map(column=>column.name));
if(!historicalPlaceColumns.has('latitude'))db.exec('ALTER TABLE historical_places ADD COLUMN latitude REAL DEFAULT NULL');
if(!historicalPlaceColumns.has('longitude'))db.exec('ALTER TABLE historical_places ADD COLUMN longitude REAL DEFAULT NULL');
const peopleHistoricalColumns=new Set(db.prepare('PRAGMA table_info(people)').all().map(column=>column.name));
if(!peopleHistoricalColumns.has('birth_historical_place_id'))db.exec('ALTER TABLE people ADD COLUMN birth_historical_place_id INTEGER DEFAULT NULL');
if(!peopleHistoricalColumns.has('death_historical_place_id'))db.exec('ALTER TABLE people ADD COLUMN death_historical_place_id INTEGER DEFAULT NULL');
const personEventHistoricalColumns=new Set(db.prepare('PRAGMA table_info(person_events)').all().map(column=>column.name));
if(!personEventHistoricalColumns.has('historical_place_id'))db.exec('ALTER TABLE person_events ADD COLUMN historical_place_id INTEGER DEFAULT NULL');
const familyEventHistoricalColumns=new Set(db.prepare('PRAGMA table_info(family_events)').all().map(column=>column.name));
if(!familyEventHistoricalColumns.has('historical_place_id'))db.exec('ALTER TABLE family_events ADD COLUMN historical_place_id INTEGER DEFAULT NULL');


export default db;


// Disposition graphique personnalisée de chaque arbre, indépendante des liens de parenté.
db.exec(`CREATE TABLE IF NOT EXISTS tree_layouts (
  tree_id INTEGER PRIMARY KEY REFERENCES trees(id) ON DELETE CASCADE,
  layout_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);`);
