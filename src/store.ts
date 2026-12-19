import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';
import { AuditResult, AuditVerdict, StoredAuditRecord } from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export class AuditStore {
  private pool: Pool | null = null;
  private storageMode: 'postgres' | 'memory' = 'memory';
  private readonly schemaName: string;
  private memoryHistory: StoredAuditRecord[] = [];
  private nextId = 1;

  constructor(databaseUrl?: string, schemaName = 'cors_csp_preflight_lab') {
    const safeSchema = /^[a-z_][a-z0-9_]*$/.test(schemaName)
      ? schemaName
      : 'cors_csp_preflight_lab';
    this.schemaName = safeSchema;

    if (databaseUrl && databaseUrl.trim().length > 0) {
      this.pool = new Pool({
        connectionString: databaseUrl.trim(),
        connectionTimeoutMillis: 4000,
        idleTimeoutMillis: 30000,
        max: 5,
        ssl: databaseUrl.includes('sslmode=require')
          ? { rejectUnauthorized: false }
          : undefined,
      });
    }
  }

  get mode(): 'postgres' | 'memory' {
    return this.storageMode;
  }

  get schema(): string {
    return this.schemaName;
  }

  async init(): Promise<void> {
    if (!this.pool) {
      this.storageMode = 'memory';
      return;
    }

    try {
      const migrationPath = path.resolve(__dirname, '../../migrations/001_init.sql');
      const rawSql = fs.existsSync(migrationPath)
        ? fs.readFileSync(migrationPath, 'utf-8')
        : `
          CREATE SCHEMA IF NOT EXISTS ${this.schemaName};
          CREATE TABLE IF NOT EXISTS ${this.schemaName}.policy_audits (
            id SERIAL PRIMARY KEY,
            preset_id VARCHAR(64) NOT NULL,
            scenario_label VARCHAR(160) NOT NULL,
            verdict VARCHAR(32) NOT NULL,
            health_score INTEGER NOT NULL DEFAULT 100,
            preflight_required BOOLEAN NOT NULL DEFAULT FALSE,
            finding_count INTEGER NOT NULL DEFAULT 0,
            probes_passed INTEGER NOT NULL DEFAULT 0,
            probes_total INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
          );
        `;
      const sql = rawSql.replace(/cors_csp_preflight_lab/g, this.schemaName);
      await this.pool.query(sql);
      this.storageMode = 'postgres';
    } catch (err) {
      console.warn(
        `[store] PostgreSQL unavailable, using in-memory fallback: ${(err as Error).message}`
      );
      this.storageMode = 'memory';
      if (this.pool) {
        await this.pool.end().catch(() => {});
        this.pool = null;
      }
    }
  }

  async recordAudit(presetId: string, result: AuditResult): Promise<StoredAuditRecord> {
    const cleanPreset = (presetId || 'custom').slice(0, 64);
    const cleanLabel = (result.scenarioLabel || 'Custom Policy Audit').slice(0, 160);

    if (this.storageMode === 'postgres' && this.pool) {
      try {
        const res = await this.pool.query(
          `INSERT INTO ${this.schemaName}.policy_audits
            (preset_id, scenario_label, verdict, health_score, preflight_required, finding_count, probes_passed, probes_total)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, preset_id, scenario_label, verdict, health_score, preflight_required, finding_count, probes_passed, probes_total, created_at`,
          [
            cleanPreset,
            cleanLabel,
            result.verdict,
            result.healthScore,
            result.preflightRequired,
            result.findings.length,
            result.probesPassed,
            result.probesTotal,
          ]
        );
        const row = res.rows[0];
        return {
          id: Number(row.id),
          presetId: row.preset_id,
          scenarioLabel: row.scenario_label,
          verdict: row.verdict as AuditVerdict,
          healthScore: Number(row.health_score),
          preflightRequired: Boolean(row.preflight_required),
          findingCount: Number(row.finding_count),
          probesPassed: Number(row.probes_passed),
          probesTotal: Number(row.probes_total),
          createdAt: new Date(row.created_at).toISOString(),
        };
      } catch (err) {
        console.warn(`[store] Postgres insert failed, falling back to memory: ${(err as Error).message}`);
      }
    }

    const record: StoredAuditRecord = {
      id: this.nextId++,
      presetId: cleanPreset,
      scenarioLabel: cleanLabel,
      verdict: result.verdict,
      healthScore: result.healthScore,
      preflightRequired: result.preflightRequired,
      findingCount: result.findings.length,
      probesPassed: result.probesPassed,
      probesTotal: result.probesTotal,
      createdAt: new Date().toISOString(),
    };
    this.memoryHistory.unshift(record);
    if (this.memoryHistory.length > 40) {
      this.memoryHistory.pop();
    }
    return record;
  }

  async listHistory(limit = 20): Promise<StoredAuditRecord[]> {
    const safeLimit = Math.max(1, Math.min(50, limit));
    if (this.storageMode === 'postgres' && this.pool) {
      try {
        const res = await this.pool.query(
          `SELECT id, preset_id, scenario_label, verdict, health_score, preflight_required, finding_count, probes_passed, probes_total, created_at
           FROM ${this.schemaName}.policy_audits
           ORDER BY created_at DESC
           LIMIT $1`,
          [safeLimit]
        );
        return res.rows.map((row) => ({
          id: Number(row.id),
          presetId: row.preset_id,
          scenarioLabel: row.scenario_label,
          verdict: row.verdict as AuditVerdict,
          healthScore: Number(row.health_score),
          preflightRequired: Boolean(row.preflight_required),
          findingCount: Number(row.finding_count),
          probesPassed: Number(row.probes_passed),
          probesTotal: Number(row.probes_total),
          createdAt: new Date(row.created_at).toISOString(),
        }));
      } catch (err) {
        console.warn(`[store] Postgres query failed: ${(err as Error).message}`);
      }
    }
    return this.memoryHistory.slice(0, safeLimit);
  }
}
