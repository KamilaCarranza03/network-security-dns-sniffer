from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
import numpy as np

# Training Data
urls = [
    "google.com", "example.com", "malicious.com", "evil.com", 
    "yahoo.com", "securewebsite.org", "badwebsite.xyz"
]
labels = [0, 0, 1, 1, 0, 0, 1]  # 0 = segura, 1 = maliciosa

vectorizer = CountVectorizer(analyzer='char_wb', ngram_range=(3, 3))
X = vectorizer.fit_transform(urls).toarray()
y = np.array(labels)

# Training
model = LogisticRegression()
model.fit(X, y)

# Funtion to verify
def verify_url(url):
    url_features = vectorizer.transform([url]).toarray()
    prediction = model.predict(url_features)
    return prediction[0] == 1  # True = maliciosa
