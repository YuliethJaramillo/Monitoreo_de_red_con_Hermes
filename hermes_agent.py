import telebot
import requests
import threading
import time

# Importamos todas las 4 funciones individuales y las globales
from skill_mininet_ssh import (
    auditoria_global_ping, 
    auditoria_global_traceroute, 
    diagnosticar_ping,
    diagnosticar_traceroute,
    consultar_tabla_arp,
    consultar_snmp_basico,
    ejecutar_comando_ssh
)
from skill_ryu_api import aplicar_politica_ryu

# === CONFIGURACIÓN BASE ===
TELEGRAM_TOKEN = '8615688928:AAFtrTam7pEG6cVmqc0EXkix0RbvUs577oU'
ID_CHAT_ALERTA = '8010625386' 

# Credenciales de tus VMs
IP_MININET = "192.168.0.104"
USR_MININET = "mininet"
PWD_MININET = "mininet"
IP_RYU = "192.168.0.105"

bot = telebot.TeleBot(TELEGRAM_TOKEN)
OLLAMA_URL = "http://localhost:11434/api/generate"
MODELO_LLM = "qwen2.5:1.5b"

def consultar_ollama(prompt):
    payload = {"model": MODELO_LLM, "prompt": prompt, "stream": False}
    try:
        response = requests.post(OLLAMA_URL, json=payload)
        response.raise_for_status()
        return response.json().get("response", "Error procesando la respuesta.")
    except Exception as e:
        return f"Error conectando con Ollama: {e}"

# === TAREA CRON EN SEGUNDO PLANO (MONITOREO Y AUTOREPARACIÓN) ===
def monitoreo_proactivo():
    while True:
        time.sleep(60) 
        print("[CRON] Ejecutando monitoreo proactivo de red...")
        try:
            resultado_red = auditoria_global_ping(IP_MININET, USR_MININET, PWD_MININET)
            
            prompt = f"""Actúa como un script de monitoreo experto en NetOps. Revisa este reporte de pings. 
            ¿Hay alguna pérdida de paquetes (packet loss) que sea superior al 15% o algún host inalcanzable? 
            Si hay problemas, responde estrictamente con la palabra 'ALERTA' al inicio y explica brevemente la falla. 
            Si todo está bien, responde solo con 'NORMAL'.
            Reporte:\n{resultado_red}"""
            
            analisis = consultar_ollama(prompt)
            
            if "ALERTA" in analisis.upper():
                # 1. Avisa que encontró un problema
                mensaje_alerta = f"⚠️ *Alerta: Problema Crítico de Red Detectado*\n\n{analisis}"
                bot.send_message(ID_CHAT_ALERTA, mensaje_alerta)
                
                # 2. ACCIÓN DE AUTOREPARACIÓN AUTOMÁTICA
                time.sleep(2)
                bot.send_message(ID_CHAT_ALERTA, "🤖 *Hermes Autoreparación*: Detecté un enlace caído. Entrando a la infraestructura para levantar las interfaces de los switches a nivel de sistema operativo...")
                
                # Comando maestro de Linux: Busca todos los puertos de los switches (s1-eth1, s2-eth2, etc) y los enciende (UP)
                comando_reparar = "sudo sh -c 'for i in $(ip link | grep -oE \"s[0-9]+-eth[0-9]+\"); do ip link set $i up; done'"
                ejecutar_comando_ssh(IP_MININET, USR_MININET, PWD_MININET, comando_reparar)
                
                bot.send_message(ID_CHAT_ALERTA, "✅ Falla de infraestructura corregida. Los enlaces han sido habilitados nuevamente. Ejecuta un ping global para verificar.")
                print("[CRON] Autoreparación ejecutada con éxito.")
                
        except Exception as e:
            print(f"[CRON] Falló la ejecución de monitoreo: {e}")

# === FLUJO INTERACTIVO POR TELEGRAM ===
@bot.message_handler(func=lambda message: True)
def manejar_mensajes(message):
    texto_usuario = message.text.lower()
    bot.reply_to(message, "Analizando solicitud... ⚙️")
    
    # 1. ACCIÓN: APLICAR POLÍTICAS EN RYU DE FORMA MANUAL
    palabras_accion = ["aplica", "aplicar", "politica", "política", "ruta", "enrutamiento"]
    if any(p in texto_usuario for p in palabras_accion):
        bot.send_message(message.chat.id, "Aplicando política de enrutamiento alternativo mediante Ryu...")
        resultado_ryu = aplicar_politica_ryu(IP_RYU, dpid=1, in_port=1, out_port=3)
        bot.send_message(message.chat.id, f"✅ Reporte de Acción:\n{resultado_ryu}")
        
    # 2. AUDITORÍA BAJO DEMANDA (ENRUTAMIENTO INTELIGENTE DE SKILLS)
    elif any(p in texto_usuario for p in ["diagnostica", "diagnosticar", "ping", "revisa", "audita", "traceroute", "arp", "snmp"]):
        
        # Caso A: Si pides explícitamente la tabla ARP
        if "arp" in texto_usuario:
            bot.send_message(message.chat.id, "Consultando la tabla ARP en el host h1 de Mininet...")
            resultado_red = consultar_tabla_arp(IP_MININET, USR_MININET, PWD_MININET, origen="h1")
            tipo = "Tabla ARP (Capa 2)"
            
        # Caso B: Si pides explícitamente SNMP
        elif "snmp" in texto_usuario:
            bot.send_message(message.chat.id, "Realizando petición SNMP MIB-II al switch/router local...")
            resultado_red = consultar_snmp_basico(IP_MININET, USR_MININET, PWD_MININET, origen="h1", ip_destino="127.0.0.1")
            tipo = "Métricas SNMP"
            
        # Caso C: Si pides explícitamente un Traceroute
        elif "traceroute" in texto_usuario:
            bot.send_message(message.chat.id, "Trazando la ruta de paquetes a través de los switches...")
            resultado_red = auditoria_global_traceroute(IP_MININET, USR_MININET, PWD_MININET)
            tipo = "Traceroute Troncal"
            
        # Caso D: Si dices "diagnostica", "revisa" o "ping", hace el escaneo global por defecto
        else:
            bot.send_message(message.chat.id, "Ejecutando auditoría global de pings en la topología...")
            resultado_red = auditoria_global_ping(IP_MININET, USR_MININET, PWD_MININET)
            tipo = "Ping Global"
            
        # Procesamiento del resultado crudo con la IA
        prompt_analisis = f"Actúa como un ingeniero de NetOps. Analiza de forma concisa este resultado de {tipo} obtenido de la red:\n\n{resultado_red}"
        analisis_ia = consultar_ollama(prompt_analisis)
        bot.send_message(message.chat.id, f"💡 Diagnóstico de NetOps AI:\n{analisis_ia}")
        
    # 3. CHARLA GENERAL
    else:
        bot.reply_to(message, consultar_ollama(texto_usuario))

if __name__ == "__main__":
    print("Iniciando Hermes NetOps Agent...")
    hilo_monitoreo = threading.Thread(target=monitoreo_proactivo, daemon=True)
    hilo_monitoreo.start()
    print("Servicio de monitoreo proactivo (cada 1 min) activado.")
    bot.infinity_polling()
