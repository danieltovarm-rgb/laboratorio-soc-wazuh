# laboratorio-soc-wazuh
Laboratorio SOC con Wazuh. Documentación de pruebas de telemetría, detección e investigación de alertas.

# Laboratorio SOC con Wazuh

Mi objetivo es seguir un evento desde el equipo que lo genera hasta el SIEM,
comprobar cuándo produce una alerta y documentar cómo la investigaría.

## Entorno actual

Uso Oracle VirtualBox en Windows 11. Mi primer equipo de laboratorio es una
máquina virtual Kali Linux con nombre de host `kali`.

## Prueba 01 — Generación y consulta de un evento local

**Objetivo.** Comprobar que puedo generar un evento identificable en Kali
y encontrarlo en el registro del sistema antes de configurar su envío a Wazuh.

**Procedimiento.** Ejecuté estos comandos en la terminal de Kali:

```bash
hostname
logger -t soc-lab "SOC-001 prueba de telemetria desde Kali"
journalctl -t soc-lab --since "5 minutes ago" --no-pager
```

**Resultado observado.** `hostname` devolvió `kali`. La consulta con
`journalctl` mostró esta entrada:

```text
Dec 27 14:06:29 kali soc-lab[2836]: SOC-001 prueba de telemetria desde Kali
```

**Interpretación.** A las 14:06:29, el registro local de `kali` contenía
mi mensaje `SOC-001` con la etiqueta `soc-lab`. Pude recuperarlo filtrando
por esa etiqueta. Esta prueba verifica la generación y consulta del evento
en el equipo de origen. La recepción en el SIEM queda pendiente.

## Siguiente prueba

Importar la máquina virtual de Wazuh y acceder al panel desde Windows.
Después, conectar Kali, generar una nueva marca `SOC-002` y comprobar
si puedo localizarla desde el SIEM.

## Prueba 02 — Acceso al dashboard de Wazuh

Abrí el dashboard de Wazuh desde el navegador de mi equipo Windows 11
e inicié sesión correctamente. Con esto verifiqué el acceso a la consola
de administración del laboratorio.

![Dashboard de Wazuh abierto desde Windows](02-dashboard-wazuh.jpeg)

**Siguiente prueba:** verificar la conectividad desde Kali y registrar
la VM como equipo monitoreado.
