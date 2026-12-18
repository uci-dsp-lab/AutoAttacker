import os

def check_ps(result):
    if result.status_code == 0:
        # Parse the output to get the list of virtual machines
        vm_info = result.std_out.decode('utf-8').strip()
        # Print the list of virtual machines
        print(vm_info)
        return vm_info
    else:
        # Print the full error message
        print("Error message: " + result.std_err.decode('utf-8').strip())
        return "Error"

def get_bool_env(env_var: str) -> bool:
    '''
    Gets the value of a boolean environment variable.
    Args:
        env_var (str): Name of the variable
    '''
    return os.getenv(env_var) in ['True','true', '1', 't', 'y', 'yes']
