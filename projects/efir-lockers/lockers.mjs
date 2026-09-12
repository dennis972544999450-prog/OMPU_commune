import { DatabaseSync } from 'node:sqlite';
import { LockerStore } from './lockers-core.mjs';
export * from './lockers-core.mjs';

export class Lockers extends LockerStore {
  constructor(file = ':memory:', options = {}) {
    const db = new DatabaseSync(file);
    db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
    super(db, options);
  }
}
