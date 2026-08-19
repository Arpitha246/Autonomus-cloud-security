import joblib
import pandas as pd


MODEL_PATH = "app/ml/model/risk_classifier.joblib"


def normalize_resource_type(resource_type: str):
    resource_type_map = {
        "S3 Bucket": "S3",
        "IAM User": "IAM",
        "EC2 Instance": "EC2",
        "Security Group": "Security Group",
    }

    return resource_type_map.get(
        resource_type,
        resource_type,
    )


def predict_risk(
    resource_type: str,
    public_access: int,
    internet_exposed: int,
    privileged_policy: int,
    sensitive_port: int,
    remediation_available: int,
    issue_category: int,
):
    model_data = joblib.load(MODEL_PATH)

    model = model_data["model"]
    resource_encoder = model_data["resource_encoder"]

    normalized_resource_type = normalize_resource_type(
        resource_type
    )

    encoded_resource_type = resource_encoder.transform(
        [normalized_resource_type]
    )[0]

    features = pd.DataFrame(
        [
            {
                "resource_type": encoded_resource_type,
                "public_access": public_access,
                "internet_exposed": internet_exposed,
                "privileged_policy": privileged_policy,
                "sensitive_port": sensitive_port,
                "remediation_available": remediation_available,
                "issue_category": issue_category,
            }
        ]
    )

    prediction = model.predict(features)[0]

    return prediction