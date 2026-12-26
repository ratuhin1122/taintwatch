package pkgref

import "strings"

// WellKnown reports whether a package is on a small fixed list of very widely
// used packages. An attacker cannot register these names. The list lowers asks
// for ordinary installs; it says nothing about a compromised release.
func WellKnown(r Ref) bool {
	if r.Direct {
		return false
	}
	switch r.Ecosystem {
	case NPM:
		if scope, _, ok := strings.Cut(r.Name, "/"); ok {
			return knownScopes[scope]
		}
		return knownNPM[r.Name]
	case PyPI:
		return knownPyPI[r.Name]
	case Go:
		for _, p := range []string{"golang.org/x/", "google.golang.org/", "k8s.io/"} {
			if strings.HasPrefix(r.Name, p) {
				return true
			}
		}
	case Cargo:
		return knownCrates[r.Name]
	}
	return false
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

var (
	// Scopes belong to one owner on the npm registry.
	knownScopes = set("@types @babel @angular @nestjs @testing-library @typescript-eslint @vitejs @vue @aws-sdk @playwright @storybook @tanstack @reduxjs @prisma @eslint @anthropic-ai @modelcontextprotocol")
	knownNPM    = set(`
		react react-dom react-router react-router-dom react-redux redux next vue vue-router nuxt svelte preact solid-js
		typescript ts-node tsx eslint prettier jest vitest mocha chai sinon cypress playwright puppeteer nyc c8 husky lint-staged
		webpack webpack-cli vite rollup esbuild parcel babel-loader ts-loader css-loader style-loader postcss autoprefixer tailwindcss sass less
		express koa fastify cors helmet morgan body-parser cookie-parser multer socket.io ws passport jsonwebtoken bcrypt bcryptjs
		mongoose mongodb mysql mysql2 pg redis ioredis sequelize typeorm prisma knex sqlite3 better-sqlite3
		lodash lodash-es underscore axios node-fetch got superagent undici moment dayjs date-fns luxon uuid nanoid rxjs immer zustand
		zod joi yup ajv dotenv cross-env commander yargs chalk ora inquirer debug winston pino semver glob rimraf fs-extra mkdirp minimist
		nodemon concurrently pm2 graphql apollo-server jquery d3 three chart.js bootstrap classnames clsx styled-components framer-motion
		jsdom cheerio marked sharp nodemailer handlebars ejs pug bluebird async supertest npm-check-updates create-react-app create-next-app create-vite
	`)
	knownPyPI = set(`
		requests numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch torchvision keras transformers datasets huggingface-hub
		pytest pytest-cov pytest-asyncio pytest-mock pytest-xdist tox nox coverage hypothesis mypy ruff black flake8 isort pylint pre-commit bandit
		flask django fastapi starlette uvicorn gunicorn jinja2 werkzeug click typer rich pydantic pydantic-settings attrs marshmallow
		sqlalchemy alembic psycopg2 psycopg2-binary psycopg pymysql redis pymongo celery boto3 botocore awscli
		httpx aiohttp urllib3 certifi beautifulsoup4 lxml scrapy selenium playwright pillow opencv-python
		pyyaml toml tomli python-dotenv python-dateutil pytz tqdm six packaging setuptools wheel pip virtualenv pipenv poetry uv twine build
		cryptography pyjwt bcrypt passlib paramiko jupyter notebook jupyterlab ipython ipykernel openai anthropic langchain networkx sympy
		pyarrow openpyxl xlsxwriter psutil protobuf grpcio docker ansible sphinx mkdocs mkdocs-material plotly streamlit
	`)
	knownCrates = set(`
		serde serde-json tokio clap anyhow thiserror rand regex log env-logger tracing tracing-subscriber reqwest hyper axum actix-web
		chrono uuid futures itertools rayon syn quote proc-macro2 libc bytes once-cell lazy-static async-trait tempfile
		cargo-edit cargo-watch cargo-nextest cargo-audit cargo-deny cargo-expand ripgrep
	`)
)
