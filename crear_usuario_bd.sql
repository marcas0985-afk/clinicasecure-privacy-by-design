-- Usuario de BD con minimos privilegios (reemplaza 'cambia_esto').
CREATE USER IF NOT EXISTS 'clinica_app'@'localhost' IDENTIFIED BY 'cambia_esto';
GRANT SELECT, INSERT, UPDATE ON sistema_clinico.empleados   TO 'clinica_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON sistema_clinico.expedientes TO 'clinica_app'@'localhost';
FLUSH PRIVILEGES;
