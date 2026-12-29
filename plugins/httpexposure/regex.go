package main

import "regexp"

var (
	refGit       = regexp.MustCompile(`^ref: (refs/[^\s]{1,200})\s*$`)
	shaGit       = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?\s*$`)
	formatoGit   = regexp.MustCompile(`(?m)^\s*repositoryformatversion\s*=\s*\d`)
	remoteGit    = regexp.MustCompile(`(?m)^\s*\[remote "`)
	chiaveEnv    = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]{0,127})\s*=`)
	versionePHP  = regexp.MustCompile(`PHP Version ([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	tipoMetrica  = regexp.MustCompile(`(?m)^# TYPE [a-zA-Z_:][a-zA-Z0-9_:]* (?:counter|gauge|histogram|summary|untyped)\s*$`)
	aiutoMetrica = regexp.MustCompile(`(?m)^# HELP [a-zA-Z_:][a-zA-Z0-9_:]* `)
	contattoSec  = regexp.MustCompile(`(?im)^\s*contact\s*:\s*\S`)
	scadenzaSec  = regexp.MustCompile(`(?im)^\s*expires\s*:\s*(\S+)`)
	agenteRobots = regexp.MustCompile(`(?im)^\s*user-agent\s*:`)
	vietatoRobot = regexp.MustCompile(`(?im)^\s*disallow\s*:\s*(\S*)`)
	sensibile    = regexp.MustCompile(`(?i)pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth`)
	costantiWP   = regexp.MustCompile(`define\s*\(\s*['"](DB_NAME|DB_USER|DB_PASSWORD|DB_HOST|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY)['"]`)
)
