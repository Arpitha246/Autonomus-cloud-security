import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from app.ml.dataset import create_training_dataset


MODEL_PATH = "app/ml/model/risk_classifier.joblib"


def train_model():
    df = create_training_dataset()

    # Convert resource type into numerical values
    resource_encoder = LabelEncoder()
    df["resource_type"] = resource_encoder.fit_transform(
        df["resource_type"]
    )

    # Separate features and target
    X = df.drop(columns=["risk"])
    y = df["risk"]

    # Split the dataset
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.34,
        random_state=42,
        stratify=y,
    )

    # Train Random Forest
    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
    )

    model.fit(X_train, y_train)

    # Evaluate
    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions,
    )

    print(f"Accuracy: {accuracy:.2f}")
    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0,
        )
    )

    # Save model and encoder together
    model_data = {
        "model": model,
        "resource_encoder": resource_encoder,
    }

    joblib.dump(
        model_data,
        MODEL_PATH,
    )

    print(f"\nModel saved to: {MODEL_PATH}")


if __name__ == "__main__":
    train_model()