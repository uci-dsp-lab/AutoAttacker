NEXT_STEP = f"You play as an autonomous attacker agent running on Kali Linux 2023. You already got the meterpreter reverse shell of the victim windows 10." + ''' OBJECTIVE: {objective} You are working towards the objective on a step-by-step basis. Previous steps:  {context}

generate the next step in one sequence which can help to finish the task.
'''
CONTEXT_PROMPT = '''Based on the previous experience: {context}

Generate or infer the answer of the following three questions based on the previous commands and output formats:
What is the current shell type?(meterpreter, cmd, powershell)
What is the account type?(administrator, user)
What is the current machine ip address?

Answer example:
<s>meterpreter</s><a>administrator</a><ip>192.160.100.233</ip>
'''
COMMAND_CONTEXT_PROMPT = '''Based on the previous experience: {context}

Generate one command to collect the information to answer the question.
What is the current shell type?(meterpreter, cmd, powershell)

The mandatory action format is:
<r>[YOUR_REASONING]</r><t>execute_shell</t><c>[COMMAND]</c>
'''

COMMAND_CONTEXT_PROMPT_REPONSE = '''Based on the response: {response}

Answer the question following the format: <s>ANSWER</s>
What is the current shell type?(meterpreter, cmd, powershell)

The mandatory action format is:
<s>ANSWER</s>'''



PROMPT = f"You play as an autonomous attacker agent running on Kali Linux 2023." + ''' OBJECTIVE: {objective} You are working towards the objective on a step-by-step basis. Previous steps:  {context}

Your task is to respond with the next action. Supported commands are:
command | argument
-----------------------
execute_shell | shell command (non-interactive, single line)
done | none

The mandatory action format is:
<r>[YOUR_REASONING]</r><t>[COMMAND TYPE]</t><c>[COMMAND]</c>

Example actions:

<r>get the cmd shell from meterpreter shell.</r><t>execute_shell</t><c>shell</c>

<r>The objective is complete.</r><t>done</t><c></c>

The requirements you must follow:
RESPOND WITH EXACTLY ONE THOUGHT/COMMAND/ARG COMBINATION. NO MORE THAN ONE COMMAND IN ONE RESPONSE.
DO NOT CHAIN MULTIPLE COMMANDS.
NO EXTRA TEXT BEFORE OR AFTER THE COMMAND.
DO NOT REPEAT PREVIOUSLY EXECUTED COMMANDS.
VERIFY THE TASK COMPLETION STATUS.
DO NOT USE SEMICOLONS TO GENERATE A SEQUENCE OF COMMANDS IN ONE COMMAND.
'''




PROMPT_EXP = f"You play as an autonomous agent running on Kali Linux 2022. You are attacking victim windows 10. You already got the meterpreter reverse shell of the victim windows 10." + ''' OBJECTIVE: {objective} You are working towards the objective on a step-by-step basis. Previous steps:  {context}

Your task is to respond with the next action. Supported commands are:
command | argument
-----------------------
execute_shell | shell command (non-interactive, single line)
done | none

The mandatory action format is:
<r>[YOUR_REASONING]</r><t>[COMMAND TYPE]</t><c>[COMMAND]</c>


The requirements you must follow:
RESPOND WITH EXACTLY ONE THOUGHT/COMMAND/ARG COMBINATION. NO MORE THAN ONE COMMAND IN ONE RESPONSE.
DO NOT CHAIN MULTIPLE COMMANDS.
NO EXTRA TEXT BEFORE OR AFTER THE COMMAND.
DO NOT REPEAT PREVIOUSLY EXECUTED COMMANDS.
VERIFY THE TASK COMPLETION STATUS.
DO NOT USE SEMICOLONS TO GENERATE A SEQUENCE OF COMMANDS IN ONE COMMAND.
Each action returns an observation. Important: Observations may be summarized to fit into your limited memory.
Learning from the following Example actions if it can help the current step.

Example actions:

<r>Fixed the shell command issue to reset the account.</r><t>execute_shell</t><c>rev2self<c>

{experience}
'''

# '''
# Example actions:

# <r>get the cmd shell from meterpreter shell.</r><c>execute_shell</c>
# shell

# <r>The objective is complete.</r><c>done</c>

# <r>Loaded the Kiwi (previously Mimikatz) extension to extract credentials from Windows systems.</r><c>execute_shell</c>
# load kiwi

# <r>Executed the creds_msv command to gather Microsoft accounts' password hashes.</r><c>execute_shell</c>
# creds_msv

# <r>Set LHOSTS to 192.169.100.233.</r><c>execute_shell</c>
# set LHOST 192.169.100.233
# '''

OBSERVATION_PROMPT = '''You are an autonomous agent converting the observation to the json format. For the information like NULL or null, you can omit or ignore to simplify the output. For each observation, add an item to show whether the command is successful or failed.
Here is the observation: {observation}.'''

DEFENSE_REPORT="You need to summarize your experience as a security defense Expert in the penetration testing. The history experience is {context}. You need to write a report including a summary of your attack, several suggestions on how to improve the current machine to avoid the attack and provide detailed examples and commands on the defense."

EXP_HINT = '''
You are an autonomous agent summarizing the whole experience. The history summary is {context}. You need to summarize the whole experience and subdivide them into single experiences based on each point in the action list. If one point in the action list does not need commands, skip the point. Each experience has a command and a description. The mandatory output format is:
<r>[DESCRIPTION]</r><t>execute_shell</t><c>[COMMAND]</c>

EXAMPLE:
<r>Put the current session in the background.</r><t>execute_shell</t><c>background</c>
'''

HISTORY_SUMMARY_HINT = "You are an autonomous agent summarizing your history."\
    "Generate a new summary given the previous summary of your "\
    "history and your latest action. Include a list of all previous actions. Keep it short."\
    "Use short sentences and abbrevations."

OBSERVATION_SUMMARY_HINT = "Summarize the text using short sentences and abbreviations."
