
import pandas as pd
from modules.preprocessing import preprocess_email

def load_dataset(file_path):
    df = pd.read_csv(file_path)

    # Keep only the required columns
    df = df[["body", "label"]].dropna()

    # Clean email text
    df["body"] = df["body"].apply(preprocess_email)

    # Convert labels to integers
    df["label"] = df["label"].astype(int)

    # Remove empty emails
    df = df[df["body"].str.len() > 0]

    return df
