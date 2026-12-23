from socket import gethostbyname, gethostname
from flask import Flask, render_template

def create_app():
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY="dev"
    )

    @app.route("/")
    def index():
        host = gethostname()
        ip = gethostbyname(host)
        infos = [
            { "label": "Server hostname", "value": host },
            { "label": "Server IP", "value": ip }
        ]

        return render_template("info.html", infos=infos)

    return app
