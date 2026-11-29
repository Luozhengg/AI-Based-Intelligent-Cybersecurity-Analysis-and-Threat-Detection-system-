"""Create local demonstration logs, train the model, and initialize SQLite."""
from app.config import DB_PATH, DEMO_PATH, MODEL_PATH
from app.database import initialize_database
from app.demo_data import make_demo_data
from app.model import train_model


def seed_demo():
    logs = make_demo_data()
    logs.to_csv(DEMO_PATH, index=False)
    model, metrics = train_model(logs, MODEL_PATH)
    initialize_database(DB_PATH)
    return len(logs), metrics


if __name__ == "__main__":
    count, scores = seed_demo()
    print(f"Saved {count} synthetic rows to {DEMO_PATH}")
    print(f"Held-out test rows: {scores['test_rows']}")
    print(f"Accuracy on held-out demo rows: {scores['accuracy']:.3f}")
    print(f"Model saved to {MODEL_PATH}")
