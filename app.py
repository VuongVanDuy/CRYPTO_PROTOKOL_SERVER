from flask import Flask
from flasgger import Swagger
import yaml
from ca_server.routes import bp_ca
from ca_server.routes import bp_cert
from ca_server.routes import bp_crl
from ca_server import PORT

def create_app():
    app = Flask(__name__)
    app.config['SWAGGER'] = {
        'title': 'Educational RSA CA Server',
        'uiversion': 3,
        'openapi': '3.0.3',
    }
    with open("ca_server/openapi.yaml", "r", encoding="utf-8") as f:
        template = yaml.safe_load(f)
    Swagger(app, template=template)  # Swagger UI at /apidocs
    app.register_blueprint(bp_ca)
    app.register_blueprint(bp_cert)
    app.register_blueprint(bp_crl)
    return app

if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=PORT, debug=True)