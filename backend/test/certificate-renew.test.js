import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it, mock } from "node:test";

const keysFile = "/data/keys.json";
const credentials = "dns_example_token = not-a-real-token";

describe("certificate renew", () => {
	let db;
	let internalCertificate;
	let auditLogModel;

	before(async () => {
		// Keep the config away from /data and use a throwaway database
		process.env.NODE_CONFIG_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "npm-test-"));
		process.env.DB_SQLITE_FILE = ":memory:";
		const { existsSync, readFileSync } = fs;
		mock.method(fs, "existsSync", (file) => file === keysFile || existsSync(file));
		mock.method(fs, "readFileSync", (file, ...args) => (file === keysFile ? "{}" : readFileSync(file, ...args)));

		db = (await import("../db.js")).default();
		internalCertificate = (await import("../internal/certificate.js")).default;
		auditLogModel = (await import("../models/audit-log.js")).default;
		const certificateModel = (await import("../models/certificate.js")).default;

		await db.migrate.latest({ directory: path.join(import.meta.dirname, "../migrations") });
		await certificateModel.query().insert({
			id: 1,
			owner_user_id: 1,
			provider: "letsencrypt",
			nice_name: "example.com",
			domain_names: ["example.com"],
			meta: { dns_challenge: true, dns_provider: "example", dns_provider_credentials: credentials },
		});

		mock.method(internalCertificate, "renewLetsEncryptSslWithDnsChallenge", async () => {});
		mock.method(internalCertificate, "getCertificateInfoFromFile", async () => ({ dates: { to: 1900000000 } }));
	});

	after(async () => {
		mock.restoreAll();
		await db.destroy();
	});

	it("keeps the DNS credentials out of the response and the audit log", async () => {
		const access = { can: async () => ({ permission_visibility: "all" }), token: { getUserId: () => 1 } };

		const result = await internalCertificate.renew(access, { id: 1 }, { reload: false });

		assert.equal(result.id, 1);
		assert.equal(result.meta.dns_provider, "example");
		assert.equal(JSON.stringify(result).includes(credentials), false);

		const entry = await auditLogModel.query().where("action", "renewed").first();
		assert.equal(entry.object_id, 1);
		assert.equal(JSON.stringify(entry).includes(credentials), false);
	});
});
