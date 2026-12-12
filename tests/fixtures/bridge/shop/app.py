from flask import Flask, request
import requests

from helpers import load_conf

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    return requests.get(request.args["u"]).text


@app.route("/health")
def health():
    return _ok()


def _ok():
    return load_conf()
