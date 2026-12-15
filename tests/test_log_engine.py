from pathlib import Path
from src.log_engine import IoCExtractor, LogIngestor, ThreatClassifier


ROOT = Path(__file__).resolve().parent.parent


def test_log_distillation_on_sample_logs():
    ingestor = LogIngestor()
    content = (ROOT / "Mal_test_log.txt").read_text(encoding="utf-8")
    templates = ingestor.distill_logs(content)
    assert len(templates) == 4
    assert all("<IP>" in line for line in templates)


def test_threat_classifier_rules():
    clf = ThreatClassifier()
    assert clf.classify('GET /products.php?id=<NUM> UNION SELECT user,password FROM users-- HTTP/<NUM>.<NUM> 200')[0] == "SQL Injection"
    assert clf.classify('GET /search?q=<script>alert(1)</script> HTTP/<NUM>.<NUM> 200')[0] == "XSS"
    assert clf.classify('GET /../../../../etc/passwd HTTP/<NUM>.<NUM> 404')[0] == "Path Traversal"
    assert clf.classify('POST /login.php HTTP/<NUM>.<NUM> 401 500')[0] == "Brute Force"
    assert clf.classify('GET /index.html HTTP/<NUM>.<NUM> 200')[0] == "Benign"


def test_ioc_extractor_filters_localhost():
    extractor = IoCExtractor()
    sample = "127.0.0.1 0.0.0.0 192.168.1.50 admin@example.com"
    iocs = extractor.extract(sample)
    assert iocs["IP_Address"] == ["192.168.1.50"]
    assert iocs["Email"] == ["admin@example.com"]
