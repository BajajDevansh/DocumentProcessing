from pymongo.mongo_client import MongoClient
from pymongo.server_api import ServerApi

uri="mongodb+srv://devanshbajaj0206:<>@cluster0.7ene5.mongodb.net/?retryWrites=true&w=majority"
client=MongoClient(uri, server_api=ServerApi('1'))

db=client.DocProcessingDB


