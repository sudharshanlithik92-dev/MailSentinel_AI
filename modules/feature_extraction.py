
from sklearn.feature_extraction.text import TfidfVectorizer


class EmailFeatureExtractor:

    def __init__(self):
        self.vectorizer = TfidfVectorizer(
            max_features=5000,
            ngram_range=(1, 2),
            stop_words="english"
        )

    def fit_transform(self, emails):
        return self.vectorizer.fit_transform(emails)

    def transform(self, emails):
        return self.vectorizer.transform(emails)
