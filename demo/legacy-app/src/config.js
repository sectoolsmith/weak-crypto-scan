'use strict';

// If the variable is not set, the service starts anyway, with a key that anyone can read here.
const VAULT_KEY = process.env.VAULT_KEY || 'EXAMPLE-vault-key';

// A signing secret in the source code: everyone who can read the repository has it.
const SESSION_SECRET = 'EXAMPLE-session-secret';

module.exports = { VAULT_KEY, SESSION_SECRET };
