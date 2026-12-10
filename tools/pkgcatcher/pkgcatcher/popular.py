"""Well-known package names that attackers like to imitate.

These lists are the reference set for look-alike (typosquat) detection. A
requested name that is a small edit away from one of these, but is not itself
on the list, is suspicious. Add your own internal names in the config file
under "popular" to protect them too.
"""

PYPI = """
boto3 botocore urllib3 requests setuptools certifi charset-normalizer idna
typing-extensions python-dateutil packaging s3transfer six aiobotocore numpy
pyyaml s3fs fsspec pip cryptography grpcio-status pydantic cffi attrs
google-api-core pycparser pandas importlib-metadata jmespath rsa zipp
pyasn1 protobuf click wheel platformdirs pytz jinja2 markupsafe filelock
colorama tomli pluggy virtualenv pytest pyjwt cachetools wrapt
googleapis-common-protos sqlalchemy aiohttp jsonschema psutil pyarrow
requests-oauthlib oauthlib pygments docutils tzdata scipy greenlet
multidict yarl frozenlist aiosignal async-timeout pyparsing tqdm
openpyxl decorator exceptiongroup iniconfig soupsieve beautifulsoup4
werkzeug flask isodate lxml pillow matplotlib grpcio requests-toolbelt
httpx httpcore anyio sniffio h11 websocket-client tenacity distlib
pydantic-core annotated-types rich markdown-it-py mdurl fastapi starlette
uvicorn gunicorn django djangorestframework celery redis kombu billiard
vine amqp psycopg2 psycopg2-binary pymysql mysqlclient pymongo
scikit-learn joblib threadpoolctl networkx sympy mpmath torch torchvision
torchaudio tensorflow keras transformers tokenizers huggingface-hub
safetensors datasets accelerate sentencepiece regex nltk spacy gensim
openai anthropic langchain langchain-core langchain-community
langchain-openai llama-index tiktoken google-generativeai cohere
mistralai ollama chromadb faiss-cpu pinecone-client weaviate-client
qdrant-client sentence-transformers xgboost lightgbm catboost
statsmodels seaborn plotly bokeh dash streamlit gradio jupyter notebook
ipython ipykernel jupyterlab nbformat nbconvert black flake8 pylint
mypy isort ruff pre-commit tox coverage pytest-cov pytest-mock
pytest-asyncio hypothesis mock responses selenium playwright scrapy
paramiko fabric pexpect docker kubernetes ansible boto awscli
azure-core azure-storage-blob google-cloud-storage google-auth
python-dotenv pyopenssl bcrypt passlib itsdangerous marshmallow
arrow pendulum simplejson ujson orjson msgpack toml pyzmq
twisted tornado gevent eventlet websockets loguru structlog
alembic peewee pyodbc sqlparse elasticsearch opencv-python
imageio scikit-image shapely geopandas pyproj fiona numba cython
pybind11 cmake ninja poetry pipenv setuptools-scm build twine
"""

NPM = """
react react-dom lodash express axios chalk commander debug tslib
typescript moment request uuid async fs-extra glob minimist yargs
semver underscore bluebird classnames prop-types webpack webpack-cli
babel-core @babel/core @babel/preset-env @babel/runtime eslint prettier
jest mocha chai sinon jquery vue angular @angular/core next nuxt svelte
vite rollup esbuild parcel ts-node nodemon dotenv cors body-parser
cookie-parser jsonwebtoken bcrypt bcryptjs mongoose mongodb mysql mysql2
pg sequelize typeorm prisma @prisma/client redis ioredis socket.io
socket.io-client ws node-fetch cross-fetch got superagent cheerio
puppeteer playwright dayjs date-fns rxjs zod joi yup ajv
inquirer ora colors kleur picocolors rimraf mkdirp chokidar
cross-env concurrently npm-run-all husky lint-staged tailwindcss
postcss autoprefixer sass less styled-components @emotion/react
@mui/material antd bootstrap redux react-redux @reduxjs/toolkit
mobx react-router react-router-dom graphql apollo-server
@apollo/client nestjs @nestjs/core koa fastify hapi multer
passport passport-jwt helmet morgan winston pino uuidv4 nanoid
shelljs execa cross-spawn which open qs querystring form-data
mime mime-types iconv-lite buffer events util path-browserify
crypto-js node-forge validator sharp jimp canvas electron
react-native expo three d3 chart.js highlight.js marked
markdown-it handlebars ejs pug nunjucks core-js regenerator-runtime
whatwg-fetch @types/node @types/react eslint-plugin-react
eslint-config-airbnb ts-jest babel-jest @testing-library/react
openai @anthropic-ai/sdk langchain @langchain/core ollama
@google/generative-ai discord.js node-telegram-bot-api twilio stripe
aws-sdk @aws-sdk/client-s3 firebase firebase-admin
"""


def names(ecosystem: str, extra=()) -> set:
    raw = PYPI if ecosystem == "pypi" else NPM
    out = set(raw.split())
    out.update(extra or ())
    return out
