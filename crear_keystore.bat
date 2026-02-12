@echo off
REM Genera server.jks per l'Exercici 7 (certificats autofirmats).
REM Executar des de la carpeta arrel del projecte (on s'executa el Servidor).
keytool -genkeypair -alias server -keyalg RSA -keysize 2048 -validity 365 -keystore server.jks -storepass storepass -keypass storepass -dname "CN=ServerSSL, OU=PSP, O=Institut, L=Barcelona, ST=Catalunya, C=ES"
echo Keystore server.jks creat. Ara pots executar: java practica.u5.Servidor cert
