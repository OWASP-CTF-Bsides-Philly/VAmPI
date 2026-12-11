from config import vuln_app
import os

'''
 Decide if you want to serve a vulnerable version or not!
 DO NOTE: some functionalities may remain vulnerable even if the value is set to 0.
'''
vuln = int(os.getenv('vulnerable', 1))
# vuln=1
# token alive for how many seconds?
alive = int(os.getenv('tokentimetolive', 60))


# start the app with port 5000 and debug on!
if __name__ == '__main__':
    vuln_app.run(host='0.0.0.0', port=5000, debug=True)
