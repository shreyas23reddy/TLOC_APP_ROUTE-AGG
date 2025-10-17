import logging
import requests
import json
import datetime
from tqdm import tqdm

# Disable SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configure logging
logging.basicConfig(filename='script_log.log', level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

    

# Function to extract JSESSION ID from response
def get_jsession(response):
    logging.info("********Inside get_jsession function*******")
    jsession_id = ''
    try:
        if response:
            if response.status_code == 200:
                cookies = response.headers["set-cookie"] if "set-cookie" in response.headers else response.headers["Set-Cookie"]
                if cookies:
                    jsessionid = cookies.split(";")
                    return jsessionid[0]
    except Exception as e:
        logging.exception("No valid JSESSION ID returned\n" + str(e))
    return jsession_id

# Function to generate JSESSION ID
def generate_jsession(base_url, username, password):
    try:
        logging.info("*******Inside the get_jsession id function*********")
        url = base_url + "/j_security_check"
        payload = {'j_username' : username, 'j_password' : password}
        url_without_port = ':'.join(base_url.split(':')[:-1]) + "/j_security_check"
        response = {}
        try:
            logging.info("****Get jsession_id without port :: *******{}*************".format(url_without_port))
            response = requests.post(url=url_without_port, data=payload, verify=False)
            logging.info('status_code without port form get jsession_id' + str(response.status_code))
        except Exception as e:
            logging.exception("Expcetion while getting jsession id without port \n" + str(e))
        jsession_id = get_jsession(response)
        if jsession_id == '':
            logging.info("****Get jsession_id with port :: *******{}*************".format(url))
            try:
                response = requests.post(url=url, data=payload, verify=False)
                logging.info('status_code with port form get jsession_id' + str(response.status_code))
            except Exception as e:
                logging.exception("Expcetion while getting jsession id with port \n" + str(e))
            jsessionid = get_jsession(response)
            return jsessionid, 'port'
        else:
            return jsession_id, ''

    except Exception as e:
        logging.exception('Exception inside generate_jsession' + str(e))
    return None, 400

# Function to get token using JSESSION ID
def get_token(base_url, username,password):
    try:
        logging.info("*******Inside the token function*********")
        jsessionid, cond = generate_jsession(base_url,username,password)
        if jsessionid:
            headers = {'Cookie': jsessionid}
            url = base_url + "/dataservice/client/token"
            url_without_port = ':'.join(base_url.split(':')[:-1]) + "/dataservice/client/token"
            if cond != 'port':
                logging.info("****Get token without port :: *******{}*************".format(url_without_port))
                response = requests.get(url=url_without_port, headers=headers, verify=False)
                logging.info('status_code without port form get token' + str(response.status_code))
            else:
                logging.info("****Get token with port :: *******{}*************".format(url))
                response = requests.get(url=url, headers=headers, verify=False)
                logging.info('status_code with port form get token' + str(response.status_code))
            if response.status_code == 200:
                return response.text, jsessionid
    except Exception as e:
        logging.exception('Exception inside get_token' + str(e))
    return None, 400

# Function to execute GET API requests
def api_checks_execution(header,url):
    try:
        logging.info("GET REQUEST - url  = " + str(url))
        api_response = requests.get(url, verify=False, headers=header)
        logging.info("api_response.raise_for_status = " + str(api_response.raise_for_status()))
        api_response.raise_for_status()
        if api_response.status_code == 200:
            return api_response.json()
    except Exception as e:
        logging.exception('Exception inside api_checks_execution' + str(e))
        logging.exception('FAILED: Not able to get ' + str(url))
    return None, 400

# Function to execute POST API requests
def api_post_execution(header,url, payload):
    try:
        logging.info("POST request - url = " + str(url))
        api_response = requests.post(url, verify=False, headers=header, data=json.dumps(payload))
        logging.info("api_response.raise_for_status = " + str(api_response.raise_for_status()))
        api_response.raise_for_status()
        if api_response.status_code == 200:
            return api_response.json()
    except Exception as e:
        logging.exception('Exception inside api_checks_execution' + str(e))
        logging.exception('FAILED: Not able to get ' + str(url))
    return None, 400

def convert_epoch_to_utc_datetime(epoch_timestamp):
    """
    Converts an epoch timestamp (seconds since the epoch) to a UTC datetime object.

    Args:
        epoch_timestamp (int or float): The epoch timestamp to convert.

    Returns:
        datetime.datetime: The corresponding UTC datetime object.
    """
    try:
        dt_object_utc = datetime.utcfromtimestamp(epoch_timestamp)
        return dt_object_utc
    except (ValueError, TypeError) as e:
        print(f"Error converting timestamp: {e}")
        return None

def alert_status(system_ip, local_color, loss_value, latency_value, jitter_value):
    print(f"threshold breached for System IP: {system_ip}, Local Color: {local_color} with Loss: {loss_value}%, Latency: {latency_value}ms, Jitter: {jitter_value}ms")


def ziptron(ip_address, port, admin_username, admin_password,system_ip_list, loss_sla_treshold, latency_sla_treshold, jitter_sla_treshold):
    base_url = "https://%s:%s"%(ip_address, port)
    token_var, jsessionid = get_token(base_url, admin_username, admin_password)
    if token_var is not None and jsessionid != 400:
        api_header = {'Content-Type': "application/json", 'Cookie': jsessionid, 'X-XSRF-TOKEN': token_var}
    elif jsessionid != 400:
        api_header = {'Content-Type': "application/json", 'Cookie': jsessionid}
    else:
        logging.error('********Could not run the checks*******')
        return {'msg': 'Could not run the checks'}

    endpoint = "/dataservice/statistics/approute/aggregation"
    url = base_url + endpoint
    
    logging.info("*******Iterate all system from the list*********")
    for sys_iter in system_ip_list:
        
        payload = {
                        "query": {
                            "condition": "AND","rules": [
                            {
                                "value": ["1"],"field": "entry_time","type": "date","operator": "last_n_hours"
                            },
                            {
                                "value": [sys_iter],"field": "vdevice_name","type": "string","operator": "in"
                            },
                            {
                                "value": ["100"],"field": "loss_percentage","type": "number","operator": "less"
                            }
                            ]
                        },
                        "aggregation": {
                            "field": [
                            {
                                "property": "local_color","sequence": 1,"order": "asc"
                            }
                            ],
                            "metrics": [
                            {
                                "property": "loss_percentage","type": "avg"
                            },
                            {
                                "property": "latency","type": "avg"
                            },
                            {
                                "property": "jitter","type": "avg"
                            }
                            ]
                        }
                        }
    
        logging.info(f"*******Execute Post request to get the aggerated value {sys_iter}*********")
        response = api_post_execution(api_header, url, payload=payload)
        logging.info(f"******* Iterate the response from {sys_iter} to get per transport level*********")
        for data_iter in response['data']:
            
            loss_value = float(data_iter['loss_percentage'])
            latency_value = float(data_iter['latency'])
            jitter_value = float(data_iter['jitter'])
            local_color = data_iter['local_color']
            
            if loss_value >= loss_sla_treshold or latency_value >= latency_sla_treshold or jitter_value >= jitter_sla_treshold:
                alert_status(sys_iter, local_color, loss_value, latency_value, jitter_value)

            
    
    
# Entry point for the script
if __name__ == "__main__":
    try:
        # Set IP address, port, username, and password
        ip_address = "128.107.222.198"
        #ip_address = ""
        port = "8443"
        #port = "8443"
        admin_username = "admin"
        admin_password = "C1sco12345!"
        system_IP_list = ["10.0.0.1", "10.0.0.2","10.0.0.3","10.0.0.4"]  # Example system IP addresses
        loss_sla_treshold = 1  # Example SLA threshold
        latency_sla_treshold = 0.49  # Example SLA threshold
        jitter_sla_treshold = 10  # Example SLA threshold
        
        ziptron(ip_address, port, admin_username, admin_password, system_IP_list, loss_sla_treshold, latency_sla_treshold, jitter_sla_treshold)
        
    except Exception as e:
        logging.error("Exception occurred inside main function" + str(e))