from http.server import BaseHTTPRequestHandler, HTTPServer
import json

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

config = {
    "nlp_engine_name": "spacy",
    "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]
}

provider = NlpEngineProvider(nlp_configuration=config)
analyzer = AnalyzerEngine(nlp_engine=provider.create_engine())


class PresidioHandler(BaseHTTPRequestHandler):

    def add_cors_headers(self):
        self.send_header(
            "Access-Control-Allow-Origin",
            "http://127.0.0.1:3080"
        )
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self):
        self.send_response(204)
        self.add_cors_headers()
        self.end_headers()

    def do_POST(self):
        if self.path != "/analyze":
            self.send_error(404)
            return

        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length))
        text = body.get("text", "")

        if not isinstance(text, str):
            self.send_error(400, "Text must be a string")
            return

        results = analyzer.analyze(text=text, language="en")

        entities = [
            {
                "type": item.entity_type,
                "label": text[item.start:item.end],
                "start": item.start,
                "end": item.end,
                "confidence": round(item.score, 2)
            }
            for item in results
        ]

        response = json.dumps({"entities": entities}).encode("utf-8")

        self.send_response(200)
        self.add_cors_headers()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 5055), PresidioHandler)
    print("Presidio service running at http://127.0.0.1:5055")
    server.serve_forever()
