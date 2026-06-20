import paramiko
import threading
import time

class SSHManager:
    """Clase Singleton para mantener una conexión SSH persistente y segura."""
    _instancia = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instancia is None:
                cls._instancia = super(SSHManager, cls).__new__(cls)
                cls._instancia.cliente = None
                cls._instancia.ip = None
                cls._instancia.usr = None
                cls._instancia.pwd = None
        return cls._instancia

    def conectar(self, ip, usuario, contrasena):
        """Abre la conexión solo si está cerrada."""
        if self.cliente is not None and self.cliente.get_transport() is not None and self.cliente.get_transport().is_active():
            return True # Ya está conectado

        self.ip, self.usr, self.pwd = ip, usuario, contrasena
        self.cliente = paramiko.SSHClient()
        self.cliente.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        try:
            # Banner timeout extendido para evitar el Error 10038
            self.cliente.connect(hostname=ip, username=usuario, password=contrasena, timeout=20, banner_timeout=20)
            return True
        except Exception as e:
            self.cliente = None
            return f"Fallo al conectar: {e}"

    def ejecutar(self, comando):
        """Ejecuta un comando usando la conexión persistente."""
        with self._lock:
            # Auto-reconexión si el servidor nos botó
            self.conectar(self.ip, self.usr, self.pwd)
            
            if not self.cliente:
                 return "Error: No hay conexión SSH activa."

            try:
                stdin, stdout, stderr = self.cliente.exec_command(comando)
                
                # Evita bloqueos infinitos si un comando se queda pegado
                stdout.channel.settimeout(15) 
                
                resultado = stdout.read().decode('utf-8')
                errores = stderr.read().decode('utf-8')
                return errores if errores else resultado
            except Exception as e:
                return f"Fallo ejecutando comando: {e}"

# Instancia global del gestor SSH
ssh_manager = SSHManager()

def ejecutar_comando_ssh(ip, usuario, contrasena, comando):
    """Función de envoltura para no romper el código principal."""
    ssh_manager.conectar(ip, usuario, contrasena)
    # Pequeña pausa para asegurar que el socket está listo
    time.sleep(0.5) 
    return ssh_manager.ejecutar(comando)


# === HERRAMIENTAS DE DIAGNÓSTICO ===

def diagnosticar_ping(ip_mininet, usuario, contrasena, origen="h1", destino="10.0.0.4"):
    comando = f"PID=$(sudo pgrep -f 'mininet:{origen}' | head -n 1); sudo mnexec -a $PID ping -c 4 {destino}"
    return ejecutar_comando_ssh(ip_mininet, usuario, contrasena, comando)

def diagnosticar_traceroute(ip_mininet, usuario, contrasena, origen="h1", destino="10.0.0.4"):
    # Agregamos -n (no DNS) y -m 5 (máximo 5 saltos)
    comando = f"PID=$(sudo pgrep -f 'mininet:{origen}' | head -n 1); sudo mnexec -a $PID traceroute -n -m 5 {destino}"
    return ejecutar_comando_ssh(ip_mininet, usuario, contrasena, comando)

def consultar_tabla_arp(ip_mininet, usuario, contrasena, origen="h1"):
    comando = f"PID=$(sudo pgrep -f 'mininet:{origen}' | head -n 1); sudo mnexec -a $PID arp -a"
    return ejecutar_comando_ssh(ip_mininet, usuario, contrasena, comando)

def consultar_snmp_basico(ip_mininet, usuario, contrasena, origen="h1", ip_destino="127.0.0.1", comunidad="public"):
    comando = f"snmpwalk -v2c -c {comunidad} {ip_destino} 1.3.6.1.2.1.1"
    return ejecutar_comando_ssh(ip_mininet, usuario, contrasena, comando)

# === HERRAMIENTAS GLOBALES ===

def auditoria_global_ping(ip_mininet, usuario, contrasena):
    rutas = [
        {"origen": "h1", "destino": "10.0.0.2", "desc": "Switch s2 (h1 -> h2)"},
        {"origen": "h3", "destino": "10.0.0.4", "desc": "Switch s3 (h3 -> h4)"},
        {"origen": "h1", "destino": "10.0.0.4", "desc": "Troncal (h1 -> h4)"}
    ]
    reporte = "Ping Global:\n"
    for r in rutas:
        comando = f"PID=$(sudo pgrep -f 'mininet:{r['origen']}' | head -n 1); sudo mnexec -a $PID ping -c 2 {r['destino']}"
        resultado = ejecutar_comando_ssh(ip_mininet, usuario, contrasena, comando)
        reporte += f"\n--- {r['desc']} ---\n{resultado}\n"
    return reporte

def auditoria_global_traceroute(ip_mininet, usuario, contrasena):
    # Agregamos -n y -m 5 aquí también
    comando = "PID=$(sudo pgrep -f 'mininet:h1' | head -n 1); sudo mnexec -a $PID traceroute -n -m 5 10.0.0.4"
    resultado = ejecutar_comando_ssh(ip_mininet, usuario, contrasena, comando)
    return f"--- Traceroute Troncal ---\n{resultado}"
