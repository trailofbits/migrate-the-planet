import evaluate
from conftest import EXAMPLES, FINDINGS, load


def test_questions_match_example_research(tmp_path):
    out = tmp_path / "questions.json"
    evaluate.main(["questions", *map(str, FINDINGS), "--out", str(out)])
    questions = load(out)["questions"]
    answers = load(EXAMPLES / "research.json")["answers"]
    assert [evaluate.question_key(q) for q in questions] == sorted(
        evaluate.question_key(a) for a in answers
    )
    ca = next(q for q in questions if q["feature"] == "certificate-signature")
    assert ca["uses"] == [
        {
            "title": "CA certificate signing key generation",
            "algorithms": ["ECDSA secp384r1"],
            "operations": ["generate-key"],
        }
    ]
