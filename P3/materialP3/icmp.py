'''
    icmp.py
    
    Funciones necesarias para implementar el nivel ICMP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''
from ip import *
from threading import Lock
import struct

ICMP_PROTO = 1


ICMP_ECHO_REQUEST_TYPE = 8
ICMP_ECHO_REPLY_TYPE = 0

timeLock = Lock()
icmp_send_times = {}

def process_ICMP_message(us,header,data,srcIp):
    '''
        Nombre: process_ICMP_message
        Descripción: Esta función procesa un mensaje ICMP. Esta función se ejecutará por cada datagrama IP que contenga
        un 1 en el campo protocolo de IP
        Esta función debe realizar, al menos, las siguientes tareas:
            -Calcular el checksum de ICMP y comprobar si es correcto:
            -Extraer campos tipo y código de la cabecera ICMP
            -Loggear (con logging.debug) el valor de tipo y código
            -Si el tipo es ICMP_ECHO_REQUEST_TYPE:
                -Generar un mensaje de tipo ICMP_ECHO_REPLY como respuesta. Este mensaje debe contener
                los datos recibidos en el ECHO_REQUEST. Es decir, "rebotamos" los datos que nos llegan.
                -Enviar el mensaje usando la función sendICMPMessage
            -Si el tipo es ICMP_ECHO_REPLY_TYPE:
                -Extraer del diccionario icmp_send_times el valor de tiempo de envío usando como clave los campos srcIP e icmp_id e icmp_seqnum
                contenidos en el mensaje ICMP. Restar el tiempo de envio extraído con el tiempo de recepción (contenido en la estructura pcap_pkthdr)
                -Se debe proteger el acceso al diccionario de tiempos usando la variable timeLock
                -Mostrar por pantalla la resta. Este valor será una estimación del RTT
            -Si es otro tipo:
                -No hacer nada

        Argumentos:
            -us: son los datos de usuarios pasados por pcap_loop (en nuestro caso este valor será siempre None)
            -header: estructura pcap_pkthdr que contiene los campos len, caplen y ts.
            -data: array de bytes con el conenido del mensaje ICMP
            -srcIP: dirección IP que ha enviado el datagrama actual.
        Retorno: Ninguno
          
    '''

    if len(data) < 8:
        return


    type_mssg = data[0]
    code_mssg = data[1]
    checksum = struct.unpack('!H', data[2:4])[0]
    identifier = struct.unpack('!H', data[4:6])[0]
    number = struct.unpack('!H', data[6:8])[0]  
    data_mssg = data[8:]


    # Calcular el checksum de ICMP y comprobar si es correcto

    # Podemos ver si el cchecksum creado es el mismo al recibido. Si no es igual, el checksum cambio por corrupcion de datos
    # O podemos revisar si es 0 debido a la suma del final de ~s & 0xffff
    if chksum(data) != 0: #!= checksum:
        return

    logging.debug(f'[ICMP] type={type_mssg} code={code_mssg}')


    if type_mssg == ICMP_ECHO_REQUEST_TYPE:
        sendICMPMessage(data_mssg, ICMP_ECHO_REPLY_TYPE, code_mssg, identifier, number, srcIp)
        return

    elif type_mssg == ICMP_ECHO_REPLY_TYPE:
        recv_time = header.ts.tv_sec + header.ts.tv_usec * 1e-6
        value = (srcIp, identifier, number)

        with timeLock:
            send_time = icmp_send_times.pop(value, None)    

        if send_time is not None:
            print(f'RTT = {(recv_time - send_time) * 1000:.3f} ms')        
        return
    else:
        return


    

def sendICMPMessage(data,type,code,icmp_id,icmp_seqnum,dstIP):
    '''
        Nombre: sendICMPMessage
        Descripción: Esta función construye un mensaje ICMP y lo envía.
        Esta función debe realizar, al menos, las siguientes tareas:
            -Si el campo type es ICMP_ECHO_REQUEST_TYPE o ICMP_ECHO_REPLY_TYPE:
                -Construir la cabecera ICMP
                -Añadir los datos al mensaje ICMP
                -Calcular el checksum y añadirlo al mensaje donde corresponda
                -Si type es ICMP_ECHO_REQUEST_TYPE
                    -Guardar el tiempo de envío (llamando a time.time()) en el diccionario icmp_send_times
                    usando como clave el valor de dstIp+icmp_id+icmp_seqnum
                    -Se debe proteger al acceso al diccionario usando la variable timeLock

                -Llamar a sendIPDatagram para enviar el mensaje ICMP
                
            -Si no:
                -Tipo no soportado. Se devuelve False

        Argumentos:
            -data: array de bytes con los datos a incluir como payload en el mensaje ICMP
            -type: valor del campo tipo de ICMP
            -code: valor del campo code de ICMP 
            -icmp_id: entero que contiene el valor del campo ID de ICMP a enviar
            -icmp_seqnum: entero que contiene el valor del campo Seqnum de ICMP a enviar
            -dstIP: entero de 32 bits con la IP destino del mensaje ICMP
        Retorno: True o False en función de si se ha enviado el mensaje correctamente o no
          
    '''
  
    icmp_message = bytes()

    if type != ICMP_ECHO_REQUEST_TYPE and type != ICMP_ECHO_REPLY_TYPE:
        return False

    placeholder = struct.pack('!BBHHH', type, code, 0x0000, icmp_id, icmp_seqnum)
    icmp_message = placeholder + data

    # Calcular el Checksum para añadirlo despues
    checksum = chksum(icmp_message)
    icmp_message = icmp_message[:2] + struct.pack('H', checksum) + icmp_message[4:]

    if type == ICMP_ECHO_REQUEST_TYPE:
        with timeLock:
            icmp_send_times[(dstIP, icmp_id, icmp_seqnum)] = time.time()

    return sendIPDatagram(dstIP, icmp_message, ICMP_PROTO)




   
def initICMP():
    '''
        Nombre: initICMP
        Descripción: Esta función inicializa el nivel ICMP
        Esta función debe realizar, al menos, las siguientes tareas:
            -Registrar (llamando a registerIPProtocol) la función process_ICMP_message con el valor de protocolo 1

        Argumentos:
            -Ninguno
        Retorno: Ninguno
          
    '''

    registerIPProtocol(process_ICMP_message, ICMP_PROTO) # ICMP_PROTO es 1