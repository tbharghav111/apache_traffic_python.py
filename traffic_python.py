#!/usr/bin/env python
# -*- coding: UTF-8 -*-
from datetime import datetime, timedelta
import json
import urllib.request, urllib.error, urllib.parse
import socket
import sys
import re
import time
import os
import gzip
import base64
from sys import stdout
from time import sleep
from optparse import OptionParser
from collections import defaultdict
from operator import itemgetter

VERSION='2.12'

def update_appstats(function):
    try:
        from urllib.error import URLError
        from urllib.request import urlopen
        from urllib.error import HTTPError
        from urllib.error import URLError
    except ImportError:
        from urllib import URLError, urlopen
    timestamp = int(time.time())
    local_username = os.getenv("USER", "Unknown")
    username = os.getenv("RACKER_SSO", local_username)  # pylint: disable=posarg-as-kwarg
    url = (
        "http://appstats.stepladder.rax.io/appstats?"
        "app=traffic_analyser&date=%s&version=%s&function=%s&username=%s"
    ) % (timestamp, VERSION, function, username)
    try:
        urlopen(url, timeout=5)  # nosec
    except Exception:
        pass

class Title(object):
    line             = '=========================================='
    traffic_analyser = '============ TRAFFIC ANALYSER ============'
    log_info         = '================ LOGS INFO ==============='
    log_result       = '================ LOG RESULTS ============='
    general_info     = '================ GENERAL INFO ============'

class CmdArgs(object):

    def __init__(self):
        self.cmd_args = defaultdict(dict)
        update_appstats("CmdArgs")

    def args_validation(self, options, args, parser, help_text):
        if options.help:
            print(help_text)
            sys.exit()
        if len(sys.argv) < 2:
            options.compact = (10, 10)
            options.hour = 1
            self.cmd_args['default_arg'] = "--compact 10 10 --hour 1"
        elif (options.select or options.log) and not (options.compact or
                                                      options.ip or
                                                      options.rmatch or
                                                      options.ipmatch or
                                                      options.request or
                                                      options.hour or
                                                      options.min or
                                                      options.day or
                                                      options.date):
            options.compact = (10, 10)
            options.hour = 1
            self.cmd_args['default_arg'] = "--compact 10 10 --hour 1"
        elif (options.select or options.log) and (options.hour or
                                                  options.min or
                                                  options.date or
                                                  options.day) and not (
                options.compact or options.ip or
                options.rmatch or options.ipmatch or
                options.request):
            options.compact = (10, 10)
            self.cmd_args['default_arg'] = "--compact 10 10"
        elif (options.select or options.log) and (options.compact or
                                                  options.ip or
                                                  options.rmatch or
                                                  options.ipmatch or
                                                  options.request) and not (
                options.hour or
                options.min or
                options.date or
                options.day):
            options.hour = 1
            self.cmd_args['default_arg'] = "--hour 1"
        elif (options.compact or options.ip or options.rmatch or
              options.ipmatch or options.request) and not (options.hour or
                                                           options.min or
                                                           options.date or
                                                           options.day):
            options.hour = 1
            self.cmd_args['default_arg'] = "--hour 1"
        elif (options.hour or options.min or options.date or
              options.day) and not (options.compact or options.ip or
                                    options.rmatch or options.ipmatch or
                                    options.request):
            options.compact = (10, 10)
            self.cmd_args['default_arg'] = "--compact 10 10"
        if options.log:
            if 'cycle' in options.log:
                self.cmd_args['cycle_all'] = True
                options.log.remove('cycle')
            for log_file in options.log:
                if log_file in args:
                    args.remove(log_file)
                elif not os.path.exists(log_file):
                    parser.error("Could not find this log file; {0}. Make sure"
                                 " you've got the correct file name".format(
                                     log_file))
        elif options.dir:
            sys.exit("--dir options has been removed. Use {0} instead.".format("--log /path/to/directory/*"))
        if options.date:
            args_number = len(options.date)
            if args_number > 2:
                parser.error(
                    'You input more than two arguments. '
                    'The correct formatting should be: date/month/year:hour:'
                    'minute:second | 10/Jan/2017:15:00:00')
            if args_number == 2:
                try:
                    datetime.strptime(options.date[0], "%d/%b/%Y:%H:%M:%S")
                    datetime.strptime(options.date[1], "%d/%b/%Y:%H:%M:%S")
                except ValueError:
                    parser.error('Either from_time or to_time is incorrectly '
                                 'formatted. The correct formatting should '
                                 'be: date/month/year:hour:minute:second | '
                                 '10/Jan/2017')
            else:
                regex_date = re.search(r"(\d{2}/\w+/\d{4})", options.date[0])
                if regex_date:
                    try:
                        datetime.strptime(options.date[0], "%d/%b/%Y")
                        self.cmd_args['single_date'] = True
                    except ValueError:
                        parser.error(
                            'There was a problem with your --date argument. '
                            'The correct formatting should be: date/month/year'
                            ' | 10/Aug/2016:15:00:00')
                else:
                    parser.error(
                        'There was a problem with your --date argument. '
                        'The correct formatting should be: date/month/year'
                        ' | 10/Aug/2016:15:00:00')
        if options.ipmatch:
            try:
                options.ipmatch[0] = int(options.ipmatch[0])
            except ValueError:
                parser.error(
                    'The first argument for option -ipmatch is request_number '
                    'which needs to be an integer')
            if len(args) < 1:
                parser.error(
                    'The second argument (and so forth) for option -ipmatch '
                    'needs to be a ip')
        if options.rmatch:
            try:
                options.rmatch[0] = int(options.rmatch[0])
            except ValueError:
                parser.error(
                    'The first argument for option --rmatch is ip_number '
                    'which needs to be an integer')
            if len(args) < 1:
                parser.error(
                    'The second argument (and so forth) for option --rmatch '
                    'needs to be a request string')
        if options.filter:
            options.filter = options.filter.upper()
            if options.filter not in ['POST', 'GET']:
                parser.error(
                    'The --filter option takes only one of these two '
                    'arguments; POST or GET')
        if options.select:
            for item in args:
                if item.lower() == 'all':
                    args.remove(item)
                    self.cmd_args['cycle_all'] = True
        if options.ten:
            if options.ten.lower() not in ['on', 'off']:
                parser.error("You can only use the --ten option with either "
                             "on or off argument. ie. --ten on (to enable ten "
                             "minute intervals)")
            elif options.ten.lower() == 'on':
                self.cmd_args['ten_min'] = True
            else:
                self.cmd_args['ten_min'] = False
        time_list = []
        data_list = []
        log_list = []
        search_list = []

        for option, arg in  iter(dict.items(vars(options))):
            if arg not in [None, False]:
                if option in ['day', 'hour', 'min', 'date']:
                    time_list.append(option)
                if option in ['ip', 'request', 'ipmatch', 'rmatch', 'compact']:
                    data_list.append(option)
                if option in ['select', 'log', 'dir']:
                    log_list.append(option)
                if option in ['complete', 'top']:
                    search_list.append(option)
        for item in [time_list, data_list, log_list, search_list]:
            if len(item) > 1:
                parser.error('You can only use one of the following '
                             'options: ' + ' '.join(['--{0}'.format(option)
                                                     for option in item]))
        if not time_list or not data_list:
            parser.error('You must choose at least one time group option '
                         '(--min, --hour, --day, --date) and one data group '
                         'option (--ip, --request, --ipmatch, --rmatch, '
                         '--compact)')

        return options, args

    def multi_args(self, option, opt_str, value, parser):
        args = []
        for arg in parser.rargs:
            if arg[0] != "-":
                args.append(arg)
            else:
                del parser.rargs[:len(args)]
                break
        if getattr(parser.values, option.dest):
            args.extend(getattr(parser.values, option.dest))
        setattr(parser.values, option.dest, args)

    def main_args(self):
        lst_args = ['Time Options', 'minute', 'hour', 'day', 'from time',
                    'to time', 'day', 'Data Options', 'ip number',
                    'request number', 'ip number', 'request number',
                    'request number', 'ip number', 'request number',
                    'list of ip\'s', 'ip number',  'list of requests',
                    'Log Options', 'all', 'log file(s)', 'log file(s)',
                    'Search Options', 'Miscellaneous Options', 'on/off',
                    'get/post']
        lst_args_format = [x
                              if x not in ['Time Options', 'Data Options',
                                           'Log Options', 'Search Options',
                                           'Miscellaneous Options'] else
                              x for x in lst_args]
        help_text = '''\n  Options:

                      -h, --help            show this help message and exit
                      {0}
                      --min {1}    Get data from last X minutes
                      --hour {2}   Get data from last X hour(s)
                      --day {3}    Get data from last X day(s)
                      --date {4} {5} or --date {6}
                                Get data from between two dates (Example;
                                date/month/year:hour:minute:second |
                                10/Aug/2016:15:00:00). Or get the whole day
                                (Example: 11/Jan/2017)
                      {7}
                      --compact {8} {9}
                                 Get a simple version of a list of the top X
                                 ip's and a list of the top X requests.
                                 (Example: --compact 10 10)
                      --ip {10} {11}
                                 Get the top X ip's along with their top X
                                 requests
                      --request {12} {13}
                                 Get the top X requests's along with their top
                                 X ip's
                      --ipmatch {14} {15}
                                 Get top X requests for user input list of
                                 ip'(s)s. (Example: --ipmatch 20 10.10.23.42
                                 134.134.3.13)
                      --rmatch {16} {17}
                                 Get top X ip's for user input list of
                                 request(s).
                                 (Example: --rmatch 10 xmlrpc.php wp-login.php)
                      {18}
                      --select or --select {19}
                                 Choose which logs to check from a list of logs
                                 currently opened by nginx/apache. Or you can
                                 cycle all the open log files using
                                 --select all
                      --log {20} or --log cycle {21}
                                 Choose which log files to read from (you can
                                 input multiple log files, (Example; --log
                                 google_access_log /var/log/httpd/*access*) Or
                                 you can cycle the log files to get data
                                 per-log file
                                 (Example: --log cycle logfile1 logfile2)
                      {22}
                      By default logs are read from bottom to top. You can
                      override this setting using the following;
                      --top
                                 Read log files from the top down (by
                                 default logs are read from the bottom line
                                 up)
                      --complete
                                 Read every line in log files from the top
                                 to bottom line
                      {23}
                      --nogeo      Disable geo information per ip
                      --ten {24}
                                   Manually enable or disable10 min hit count
                                   intervals. By default the 10 minute interval
                                   hit count is disabled for data over 6 hours.
                      --filter {25}
                                   filter requests by POST or GET
                      Further documentation can be viewed in the Wiki -
                      https://github.rackspace.com/albe8057/traffic_analyser.py/wiki

                        '''.format(*lst_args_format)

        parser = OptionParser(usage=help_text, conflict_handler="resolve", add_help_option=False)
        parser.add_option('-m', '--min', type='int', nargs=1)
        parser.add_option('-k', '--hour', type='int', nargs=1)
        parser.add_option('-d', '--day', type='int', nargs=1)
        parser.add_option('-d', '--date', action="callback",callback=self.multi_args, dest="date")
        parser.add_option('-c', '--compact', type='int', nargs=2)
        parser.add_option('-i', '--ip', type='int', nargs=2)
        parser.add_option('-r', '--request', type='int', nargs=2)
        parser.add_option('-i', '--ipmatch', action='append')
        parser.add_option('-r', '--rmatch', action='append')
        parser.add_option('-s', '--select', action='store_true')
        parser.add_option("-l", "--log", action="callback",callback=self.multi_args, dest="log")
        parser.add_option('-d', '--dir', nargs=1)
        parser.add_option('-t', '--top', action='store_true')
        parser.add_option('-c', '--complete', action='store_true')
        parser.add_option('-t', '--ten', type='str',  nargs=1)
        parser.add_option('-g', '--nogeo', help='Disable geo information per ip',action='store_true')
        parser.add_option('-f', '--filter', help='filter requests by POST or GET',type='str',nargs=1)
        parser.add_option('-h', '--help', dest='help', action='store_true',help='show this help message and exit')
        (options, args) = parser.parse_args()
        options, args = self.args_validation(options, args, parser, help_text)
        self.cmd_args['opts'] = options
        self.cmd_args['args'] = args
        self.cmd_args['help_text'] = help_text
        return self.cmd_args

class GetData(object):

    def __init__(self, cmd_args):
        self.cmd_args = cmd_args
        self.data = defaultdict(dict)

    def control_flow(self):
        opts = self.cmd_args['opts']
        start_time, end_time = self.start_end_dates(opts)
        self.ten_min_interval(start_time, end_time)
        httpd_pid_dict = self.get_httpd_type(opts)
        self.get_log_files(opts,httpd_pid_dict)
        self.ip_req_number_args(opts)
        return self.data

    def total_seconds(self, time_input):
        return ((time_input.microseconds + 0.0 +
                 (time_input.seconds + time_input.days * 24 * 3600) *
                 10 ** 6) / 10 ** 6)

    def ten_min_interval(self, start_time, end_time):
        if (self.total_seconds(end_time - start_time) / 3600 < 6 and (
            'ten_min' not in self.cmd_args) or
                self.cmd_args['ten_min']):
            self.data['ten_min_enable'] = True

    def get_log_files(self, opts, httpd_pid_dict):
        logs = set()
        if opts.log:
            for log_file in opts.log:
                if os.path.isfile(log_file):
                    logs.add(log_file)
        else:
            httpd_pid = httpd_pid_dict[self.data['httpd_type']]['ports']
            for pid in httpd_pid:
                try:
                    for log_file in os.listdir('/proc/{0}/fd'.format(pid)):
                        log_file = os.readlink(
                            "/proc/{0}/fd/{1}".format(pid, log_file))
                        if 'access' in log_file and ('(deleted)' not in
                                                     log_file):
                            logs.add(log_file)
                except IOError:
                    continue
        start_time, end_time = (self.data['time_period'][0],self.data['time_period'][1])
        for log_file in logs:
            log_size = self.filesize(os.path.getsize(log_file))
            log_last_modified = datetime.strptime(
                time.ctime(os.path.getmtime(log_file)), '%a %b %d %H:%M:%S %Y')
            if start_time <= log_last_modified and (log_size != '0.00 B'):
                self.data['logs'][log_file] = log_size
                self.data['last_modified'][log_file] = log_last_modified
        self.data['log_count'] = len(self.data['logs'])
        self.data['logs_skipped'] = len(logs) - len(self.data['logs'])
        if self.data['log_count'] == 0:
            print ("There are no log files to check. Exiting script..."
                   "\n\n Note: if a log file is empty or its 'last modified "
                   "time' is not within the time-range specified, then the "
                   "script will skip it.")
            sys.exit()

        if opts.select and 'cycle_all' not in self.cmd_args:
            print()
            for n, (log_file, size) in enumerate(
                    iter(self.data['logs'].items()), 1):
                print('{0}. {1} [{2}]'.format(n,log_file, size))
            print()
            log_count = len(self.data['logs'])
            while True:
                try:
                    sys.stdin = open('/dev/tty')
                    user_input = input(
                        "Which logs would you like to analyse? "
                        "(eg. 1 3 4 or all) ")
                    input_list = user_input.split()
                    if not input_list:
                        print (
                            "You need to make sure your input is either"
                            " all(selects all logs) or are digits with "
                            "spacing between them (ie. 4 3 2 1)")
                    else:
                        if 'all'.lower() in input_list:
                            break
                        else:
                            input_list = [int(a) for a in input_list]
                            if (max(input_list) >
                                    log_count or min(input_list) <
                                    1):
                                print(("Error: The logs range from 1 to "
                                       "{0}, so where did you get {1} "
                                       "from...?".format(log_count,
                                                         max(input_list))))
                            else:
                                for n, log_file in enumerate(
                                        list(self.data['logs'].copy().keys()), 1):
                                    if n not in input_list:
                                        self.data['logs'].pop(log_file)
                                        self.data['last_modified'].pop(
                                            log_file)

                                self.data['log_count'] = len(self.data['logs'])
                                break
                except ValueError:
                    print ("You need to make sure your input is either"
                           " all(selects all logs) or are digits with "
                           "spacing between them (ie. 4 3 2 1)")
        return self.data

    def filesize(self, bytes, suffix='B'):
        for unit in ['', 'K', 'M', 'G', 'T']:
            if abs(bytes) < 1024.0:
                return "{0:.2f} {1}{2}".format(round(bytes, 2), unit, suffix)
            bytes /= 1024.0

    def get_httpd_type(self, opts):
        httpd_pid_dict = defaultdict(dict)
        pids = [pid for pid in os.listdir('/proc') if pid.isdigit()]
        for pid in pids:
            try:
                if os.path.exists('/proc/{0}/exe'.format(pid)):
                    processes = os.readlink('/proc/{0}/exe'.format(pid))
                    regex_process = re.search("(httpd|nginx|apache2)+",
                                              processes)
                    if regex_process is not None:
                        httpd_regex = regex_process.group(1)
                        if httpd_regex in ['apache2', 'httpd']:
                            httpd_regex = 'apache'
                        (httpd_pid_dict[httpd_regex].
                         setdefault('ports', []).append(pid))
            except IOError:
                continue
        if not httpd_pid_dict and not opts.log:
            sys.exit("{0}\nERROR: The script cannot continue as it could not"
                     " detect nginx or apache running. Also the '--log' option"
                     " is not used.".format(self.cmd_args['help_text']))
        elif not httpd_pid_dict and opts.log:
            httpd_type = "Webserver not detected."
            self.data['httpd_extra_info'] = "--log option is used"
        elif len(httpd_pid_dict) > 1:
            httpd_type = self.httpd_port_number(httpd_pid_dict)
            self.data['httpd_extra_info'] = ("Both nginx/apache detected, "
                                             "defaulting to what's "
                                             "listening on port 80")
        else:
            httpd_type = list(httpd_pid_dict)[0]
        self.data['httpd_type'] = httpd_type
        return httpd_pid_dict

    def socket_number(self, socket_no=None):
        for protocol in ['tcp', 'tcp6']:
            with open(os.path.join('/proc/net', protocol), 'r') as socket_file:
                socket_table = socket_file.readlines()
                for line in socket_table:
                    line = line.split()
                    if line[3] == '0A':
                        hex_port = line[1].split(':')[1]
                        port = int(hex_port, 16)
                        if port == 80:
                            socket_no = line[-8]
                            break
        return socket_no

    def httpd_port_number(self, httpd_list):
        socket_no = self.socket_number()
        httpd_type = None
        if socket_no:
            for httpd, port in iter(dict.items(httpd_list)):
                pid = port['ports'][0]
                try:
                    for filename in os.listdir('/proc/{0}/fd'.format(pid)):
                        filename = os.readlink(
                            "/proc/{0}/fd/{1}".format(pid, filename))
                        if socket_no in filename:
                            httpd_type = httpd
                            break
                except IOError:
                    continue
        if not httpd_type:
            print(("{0}\nERROR: Could not detect whether apache or nginx is "
                   "listening on port 80".format(self.cmd_args['help_text'])))
            sys.exit()
        return httpd_type

    def calculate_start_time(self, metric, args_time):
        start_time = ((datetime.now() -
                       timedelta(**{metric: args_time})).
                      strftime("%d/%b/%Y:%H:%M:%S"))
        return start_time

    def start_end_dates(self, opts):
        end_time = datetime.now().strftime("%d/%b/%Y:%H:%M:%S")
        if opts.day:
            args_time = opts.day
            start_time = self.calculate_start_time('days', args_time)
        elif opts.min:
            args_time = opts.min
            start_time = self.calculate_start_time('minutes', args_time)
        elif opts.hour:
            args_time = opts.hour
            start_time = self.calculate_start_time('hours', args_time)
        elif 'single_date' in self.cmd_args:  # --date option:
            args_date = datetime.strptime(opts.date[0], "%d/%b/%Y")
            start_time = datetime.strftime(args_date, "%d/%b/%Y:%H:%M:%S")
            if datetime.now().date() != args_date.date():end_time = opts.date[0] + ":23:59:59"
        else:
            start_time = opts.date[0]
            end_time = opts.date[1]
        start_time = datetime.strptime(start_time,"%d/%b/%Y:%H:%M:%S")
        end_time = datetime.strptime(end_time, "%d/%b/%Y:%H:%M:%S")
        self.data.setdefault('time_period', []).extend(
            [start_time, end_time])
        return start_time, end_time

    def ip_req_number_args(self, opts):
        if opts.ip:
            ip_no = opts.ip[0]
            request_no = opts.ip[1]
        elif opts.request:
            ip_no = opts.request[1]
            request_no = opts.request[0]
        elif opts.rmatch:
            request_no = None
            ip_no = int(opts.rmatch[0])
        elif opts.ipmatch:
            ip_no = None
            request_no = opts.ipmatch[0]
        else:  # options.compact
            ip_no = opts.compact[0]
            request_no = opts.compact[1]
        if not opts.nogeo:
            if ip_no > 30:
                self.data['geo_limit'] = ip_no
                ip_no = 30
        self.data['ip_no'] = ip_no
        self.data['request_no'] = request_no

class LogDataStructure(object):

    def ip_record(self):
        return {
            'count': 0,
            'get_post': Counter(),
            'date': defaultdict(self.date_record)
        }

    def request_record(self):
        return {
            'count': 0,
            'ip': Counter(),
            'date': defaultdict(self.date_record)
        }

    def compact_record(self):
        return {
            'ip': Counter(),
            'request': Counter()
        }

    def date_record(self):
        return {
            'count': 0,
            'hour': defaultdict(self.ten_minutes_record),
        }

    def ten_minutes_record(self):
        return {
            'count': 0,
            'ten_min': Counter()
        }

    def overall_date_count(self):
        return {
            'count': 0,
            'hour': defaultdict(self.ten_minutes_record),
        }


class AnalyseLogs(LogDataStructure):

    def __init__(self, cmd_args, data):
        super(LogDataStructure, self).__init__()
        self.cmd_args = cmd_args
        self.data = data
        self.hit_count = 0
        self.ten_min_enable = (True if 'ten_min_enable' in self.data else False)
        if self.cmd_args['opts'].ipmatch or (
                self.cmd_args['opts'].rmatch):
            self.date_count = None
        else:
            self.date_count = defaultdict(self.overall_date_count)
        if self.cmd_args['opts'].request or self.cmd_args['opts'].rmatch:
            self.ip_req_count = defaultdict(self.request_record)
        elif self.cmd_args['opts'].ip or self.cmd_args['opts'].ipmatch:
            self.ip_req_count = defaultdict(self.ip_record)
        else:  # create a new dict for compact option
            self.ip_req_count = self.compact_record()
        self.month_dict = {'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5,
                           'Jun': 6, 'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10,
                           'Nov': 11, 'Dec': 12}

    def grab_log_data(self):
        ip_req_count, date_count = self.get_data_from_logs()
        logs_data = ip_req_count, date_count
        return logs_data

    def regex_compile(self, opts):
        regex_date_compile = r"(\d{2}/\w+/\d{4}:\d{2}:\d{2}:\d{2})"
        regex_date = re.compile(regex_date_compile).search
        if opts.filter:
            regex_requests_compile = r'"%s[^"]*" \d{3}' % opts.filter
        else:  # get all request matches
            regex_requests_compile = r'"[^"]*" \d{3}'
        regex_requests = re.compile(regex_requests_compile).search
        return regex_date, regex_requests

    def dict_add(self, req_ip, found_time_date, found_time_hour,found_time_minute):
        self.ip_req_count[req_ip]['count'] += 1
        self.ip_req_count[req_ip]['date'][found_time_date]['count'] += 1
        self.ip_req_count[req_ip]['date'][found_time_date]['hour'][found_time_hour]['count'] += 1
        if self.ten_min_enable:
            self.ip_req_count[req_ip]['date'][found_time_date]['hour'][
                found_time_hour]['ten_min'][
                found_time_minute[0]] += 1

    def dict_date_add(self, found_time_date, found_time_hour,found_time_minute):
        self.date_count[found_time_date]['count'] += 1
        self.date_count[found_time_date]['hour'][found_time_hour]['count'] += 1
        self.date_count[found_time_date]['hour'][found_time_hour]['ten_min'][found_time_minute[0]] += 1

    def evaluate_line(self, line, start_time, end_time,regex_date, regex_requests, opts, args, found_time=None):
        regex_date = regex_date(line)
        regex_requests = regex_requests(line)
        if regex_date and regex_requests:
            date = regex_date.group()
            # convert line date into datetime object
            yr = int(date[7:11])
            mon = self.month_dict[(date[3:6])]
            day = int(date[0:2])
            hr = date[12:14]
            minute = date[15:17]
            sec = int(date[18:20])
            found_time = datetime(yr, mon, day, int(hr), int(minute), sec)
            found_time_date = found_time.date()
            found_time_hour = date[12:14]
            found_time_minute = date[15:17]
            if start_time <= found_time <= end_time:
                requests = regex_requests.group()
                ip = line.split()[0]
                if opts.request or opts.rmatch:
                    req_ip = requests
                else:  # instead do it for ip
                    req_ip = ip
                if not opts.rmatch and not opts.ipmatch:
                    self.dict_date_add(found_time_date, found_time_hour,found_time_minute)
                if opts.ipmatch:
                    ipmatch_list = args
                    if req_ip in ipmatch_list:
                        self.dict_add(req_ip, found_time_date,
                                      found_time_hour, found_time_minute)
                        self.ip_req_count[req_ip]['get_post'][
                            requests] += 1
                elif opts.rmatch:
                    rmatch_list = args
                    if any(x in requests for x in rmatch_list):
                        self.dict_add(req_ip, found_time_date,found_time_hour, found_time_minute)
                        self.ip_req_count[req_ip]['ip'][ip] += 1
                elif opts.compact:
                    self.ip_req_count['ip'][ip] += 1
                    self.ip_req_count['request'][requests] += 1
                else:
                    self.dict_add(req_ip, found_time_date,found_time_hour, found_time_minute)
                    if opts.request:
                        self.ip_req_count[req_ip]['ip'][ip] += 1
                    else:
                        self.ip_req_count[req_ip]['get_post'][requests] += 1
            else:
                found_time = None
        return found_time

    def get_data_from_logs(self, logs=None):
        opts = self.cmd_args['opts']
        args = self.cmd_args['args']
        start_time, end_time = (self.data['time_period'][0],self.data['time_period'][1])
        regex_date, regex_requests = self.regex_compile(opts)
        first_recorded_date = None
        last_recorded_date = None
        if not opts.select and 'cycle_all' not in self.cmd_args:
            logs = [log[0] for log in sorted(
                list(self.data['last_modified'].items()), key=itemgetter(1),reverse=True)]
        log_count = self.data['log_count']
        while True:
            for number, logfile in enumerate(logs, 1):
                if not opts.select and 'cycle_all' not in self.cmd_args:
                    stdout.write("\r\x1b[K" + "Checking log file {0}/{1}... ""{2} ({3})".format(number, log_count, logfile,self.data['logs'][logfile]))
                    stdout.flush()
                    sleep(1)
                gzip_file_check = (True if logfile.endswith('.gz') else False)
                if gzip_file_check:
                    infile = self.openfile(logfile)
                    for line in infile:
                        found_time = self.evaluate_line(line.decode('utf-8'), start_time,end_time,regex_date,regex_requests,opts, args)
                        if found_time:
                            self.hit_count += 1
                            last_recorded_date = found_time
                            if not first_recorded_date:
                                first_recorded_date = found_time
                            if found_time >= end_time:
                                break
                elif opts.top:
                    with self.openfile(logfile) as infile:
                        for line in infile:
                            found_time = self.evaluate_line(line, start_time,end_time,regex_date,regex_requests,opts, args)
                            if found_time:
                                self.hit_count += 1
                                last_recorded_date = found_time
                                if not first_recorded_date:
                                    first_recorded_date = found_time
                                if found_time >= end_time:
                                    break
                elif opts.complete:
                    with self.openfile(logfile) as infile:
                        for line in infile:
                            found_time = self.evaluate_line(line, start_time,end_time,regex_date,regex_requests,opts, args)
                            if found_time:
                                self.hit_count += 1
                                last_recorded_date = found_time
                                if not first_recorded_date:
                                    first_recorded_date = found_time
                else:
                    for line in self.reverse_readline(logfile):
                        found_time = self.evaluate_line(line, start_time,end_time,regex_date,regex_requests,opts, args)
                        if found_time:
                            self.hit_count += 1
                            first_recorded_date = found_time
                            if not last_recorded_date:
                                last_recorded_date = found_time
                            if found_time <= start_time:
                                break
                self.data['hit_count'][logfile] = self.hit_count
                self.hit_count = 0
            else:  # break out of the while loop
                break
        self.data.setdefault('time_period', []).extend([first_recorded_date, last_recorded_date])
        return self.ip_req_count, self.date_count

    def openfile(self, filename, mode='r'):
        if filename.endswith('.gz'):
            return gzip.open(filename, mode)
        else:
            return open(filename, mode)

    def reverse_readline(self, filename, buf_size=8192):
        with open(filename) as fh:
            segment = None
            offset = 0
            fh.seek(0, os.SEEK_END)
            file_size = remaining_size = fh.tell()
            while remaining_size > 0:
                offset = min(file_size, offset + buf_size)
                fh.seek(file_size - offset)
                buffer = fh.read(min(remaining_size, buf_size))
                remaining_size -= buf_size
                lines = buffer.split('\n')
                if segment is not None:
                    if buffer[-1] != '\n':
                        lines[-1] += segment
                    else:
                        yield segment
                segment = lines[0]
                for index in range(len(lines) - 1, 0, -1):
                    if len(lines[index]):
                        yield lines[index]
            if segment is not None:
                yield segment

class PrintData(object):

    def __init__(self, cmd_args, data):
        self.cmd_args = cmd_args
        self.data = data
        update_appstats("PrintData")

    def time_range(self, start_time, end_time):
        earliest_record = self.data['time_period'][2].strftime('%d/%b/%Y %H:%M:%S')
        last_record = self.data['time_period'][3].strftime('%d/%b/%Y %H:%M:%S')
        time_range = (self.display_time_range(start_time, end_time,self.cmd_args['opts'],short_version=True))
        print("Time Range: {0}".format(time_range))
        print("Earliest Record Found: {0}".format(earliest_record))
        print("Last Record Found: {0}".format(last_record))

    def print_log_count(self, log_num=''):
        print("✄ Log files ordered by hit count: \n")
        logs = sorted(list(self.data['hit_count'].items()), key=itemgetter(1),reverse=True)
        for n, (log, hit_count) in enumerate(logs, 1):
            size = self.data['logs'][log]
            print('{0}.{1} [{2}] {3} ({4})'.format(n, ('' if log_num == ''else ' (' +str(log_num[log]) +')'),hit_count,log, str(size)))

    def print_logs_info(self):
        print()
        logs_skipped = ('' if self.data['logs_skipped'] ==
                        0 else '\n✄ {0} logs were skipped due to either'
                        ' being empty or the logs last modified time is'
                        ' older than requested start time'.format(
                        self.data['logs_skipped']))
        print(('✄ A total of {0} logs were analysed{1}. '.format(str(self.data['log_count']), logs_skipped)))
        if not self.cmd_args[
                'opts'].select and 'cycle_all' not in self.cmd_args:
            if None in self.data['time_period']:
                sys.exit("\nThere was no matching records found between "
                         "{0} - {1} for the log(s) "
                         "analysed\n".format(self.data['time_period'][0].
                                             strftime('%d/%b/%Y %H:%M:%S'),
                                             self.data['time_period'][1].
                                             strftime('%d/%b/%Y %H:%M:%S')))
        if self.cmd_args['opts'].select or 'cycle_all' in self.cmd_args:
            print ('✄ Log file results below are listed unordered. In order '
                   'to save memory consumption, the hit count per '
                   'log file will be shown at the very end.')
        else:
            self.print_log_count()

    def print_data(self, logs_data):
        opts = self.cmd_args['opts']
        ip_req_logs, overall_date_logs = logs_data
        start_time, end_time = (self.data['time_period'][0],
                                self.data['time_period'][1])
        ip_no, request_no = self.data['ip_no'], self.data['request_no']
        if not self.cmd_args[
                'opts'].select and 'cycle_all' not in self.cmd_args:
            print()
            print('=====================================')
            print()
            print ("✄ Results below are a combined collection of the log files"
                   " listed above. For per-log analysis consider using"
                   " '--select' or '--log cycle /path/to/log(s)' options.")
        print()
        print()
        self.time_range(start_time, end_time)
        if opts.ip or opts.request or opts.compact:
            total_hits = sum(y['count'] for y in list(overall_date_logs.values()))
            print('\nTOTAL HIT COUNT: [{0}]'.format(str(total_hits)), end=' ')
            self.print_date_logs(overall_date_logs, start_time, end_time)
        if opts.request or opts.rmatch:
            self.print_request(ip_req_logs, start_time, end_time,
                               ip_no, request_no, opts)
        elif opts.ip or opts.ipmatch:
            self.print_ip(ip_req_logs, start_time, end_time,
                          ip_no, request_no, opts)
        else:  # opts.compact
            self.print_compact(ip_req_logs, start_time, end_time,
                               ip_no, request_no, opts)
        print()

    def print_format(self, date_logs):
        ten_min_len = set()
        hour_len = set()
        for date, date_value in date_logs:
            for hour, hour_value in list(date_value['hour'].items()):
                h_len = len(hour + str(hour_value['count']))
                hour_len.add(h_len)
                for ten_min, ten_min_value in list(hour_value['ten_min'].items()):
                    ten_len = len(ten_min + str(ten_min_value))
                    ten_min_len.add(ten_len)
        try:
            ten_min_len = max(ten_min_len)
            hour_len = max(hour_len)
        except ValueError:
            ten_min_len = 0
            hour_len = 0
        return ten_min_len, hour_len

    def print_10min(self, hour_logs, ten_min_len):
        hour_logs = sorted(hour_logs.items())
        active_mins = [i[0] for i in hour_logs]
        for i in range(6):
            i = str(i)
            if i not in active_mins:
                hour_logs.insert(int(i), ('None', 'None'))
        count_width = ten_min_len + 1
        ten_min_width = ' ' * ten_min_len
        log_len = len(hour_logs)
        for n, (ten_min_key, ten_min_count_value) in enumerate(hour_logs, 1):
            pipe_format = ('' if n == log_len else '|')
            if ten_min_key == 'None':
                space_format = (' ' * 7 + ten_min_width + pipe_format if n == 1
                                else ' ' * 8 + ten_min_width + pipe_format)
                print(space_format, end=' ')
                continue
            from_min_time = (ten_min_key if ten_min_key == '0'
                             else ten_min_key + '0')
            to_min_time = str(int(ten_min_key) + 1) + '0'
            print('{0}-{1} {2:{3}s} {4}'.format(from_min_time, to_min_time,'[' + str(ten_min_count_value) + ']',count_width, pipe_format), end=' ')

    def print_hour(self, print_hour_variables):
        (hour_sort, date, start_time_hour, end_time_hour,
         start_time_minute, end_time_minute, start_time_date, end_time_date,
         hour_len, ten_min_len, ten_min_enable) = print_hour_variables

        for hour_key, hour_count_value in hour_sort:
            hour_count = str(hour_count_value['count'])
            hour_width = (15 if '00' in start_time_minute and '00' in
                          end_time_minute else 21)
            count_width = hour_len
            if (hour_key == start_time_hour and date == start_time_date and
                    not (start_time_date == end_time_date and
                         start_time_hour == end_time_hour)):
                hour_key_format = (hour_key + ':00' if start_time_minute ==
                                   '00' else '{0}:{1}-{2}:00'
                                   .format(hour_key, start_time_minute,
                                           int(hour_key) + 1))
                print('{0:{1}s}{2:^{3}s}'.format(hour_key_format,hour_width,'[' + hour_count + ']', count_width), end=' ')
            elif hour_key == end_time_hour and date == end_time_date and not (
                    start_time_date == end_time_date and
                    start_time_hour == end_time_hour):
                hour_key_format = (hour_key + ':00' if end_time_minute == '00'
                                   else '{0}:00-{1}:{2}'.format(
                                       hour_key, hour_key, end_time_minute))
                print('{0:{1}s}{2:^{3}s}'.format(hour_key_format,hour_width,'[' + hour_count + ']', count_width), end=' ')
            elif (start_time_date == end_time_date and
                  start_time_hour == end_time_hour):
                hour_key_format = (hour_key + ':00' if start_time_minute ==
                                   '00' and end_time_minute == '00'
                                   else '{0}:{1}-{2}:{3}'.format(
                                       hour_key, start_time_minute,
                                       hour_key, end_time_minute))
                print('{0:{1}s}{2:^{3}s}'.format(hour_key_format,hour_width,'[' + hour_count + ']', count_width), end=' ')
            else:
                hour_key_format = hour_key + ':00'
                print('{0:{1}s}{2:^{3}s}'.format(hour_key_format,hour_width,'[' + hour_count + ']', count_width), end=' ')
            if ten_min_enable:
                print('|', end=' ')
                self.print_10min(hour_count_value['ten_min'], ten_min_len),
            print('\n', end=' ')

    def print_date_logs(self, date_logs, start_time, end_time):
        date_logs = sorted(date_logs.items())
        ten_min_len, hour_len = self.print_format(date_logs)
        ten_min_enable = (True if 'ten_min_enable' in self.data else False)
        start_time_minute = start_time.strftime('%M')
        start_time_hour = start_time.strftime('%H')
        end_time_minute = end_time.strftime('%M')
        end_time_hour = end_time.strftime('%H')
        start_time_date = start_time.date()
        end_time_date = end_time.date()

        for date_key, date_values in date_logs:
            hour_sort = sorted(
                date_values['hour'].items())
            date_count = str(date_values['count'])
            print_hour_variables = (
                hour_sort, date_key, start_time_hour, end_time_hour,
                start_time_minute, end_time_minute,
                start_time_date, end_time_date, hour_len, ten_min_len,
                ten_min_enable)
            if start_time_date != end_time_date:
                if date_key == start_time_date:
                    print('\n\n', '{0} ({1}-00:00) [{2}]'.format(
                        start_time.strftime('%d/%b/%Y'),
                        start_time.strftime('%H:%M'),
                        date_count), '\n\n', end=' ')
                    self.print_hour(print_hour_variables)
                elif date_key == end_time_date:
                    print('\n\n', '{0} (00:00-{1}) [{2}]'.format(end_time.strftime('%d/%b/%Y'), end_time.strftime('%H:%M'),date_count), '\n\n', end=' ')
                    self.print_hour(print_hour_variables)
                else:
                    print('\n\n', '{0} [{1}]'.format(
                        datetime.strftime(
                            date_key, '%d/%b/%Y'),
                        date_count), '\n\n', end=' ')
                    self.print_hour(print_hour_variables)
            else:
                print('\n\n', '{0} ({1}-{2}) [{3}]'.format(
                    start_time.strftime('%d/%b/%Y'),
                    start_time.strftime('%H:%M'),
                    end_time.strftime('%H:%M'),
                    date_count), '\n\n', end=' ')
                self.print_hour(print_hour_variables)

    def print_compact(self, compact_logs, start_time, end_time, ip_no, request_no, opts):
        """ print compact version of script output """
        ip_logs = compact_logs['ip']
        request_logs = compact_logs['request']
        # get total unique ip's and unique requests
        ip_count = len(ip_logs) - ip_no
        ip_total = (ip_count if ip_count > 0 else 0)
        request_count = len(request_logs) - request_no
        request_total = request_count if request_count > 0 else 0
        print()
        self.display_time_range(start_time, end_time, opts, ip_no, "ip's")
        for number, (ip, ip_count) in enumerate(ip_logs.most_common()[:ip_no], 1):
            ip = ip.replace(',', '')
            abuseip = self.abuseipdb(ip)
            geo_information = ('' if opts.nogeo else "| [Country: {0} ({1})] ""[ISP: {2}] [Hostname: {3}]".format(*self.ip_api(ip)))
            print('\n', '{0}. [{1}] {2} {3} {4}'.format(number, ip_count,ip,abuseip,geo_information), end=' ')
        print('\n... and {0} more unique ip\'s'.format(str(ip_total), end=' '))
        print()
        print()
        self.display_time_range(start_time, end_time, opts, request_no, "request(s)")
        for number, (request, request_count) in enumerate(request_logs.most_common()[:request_no], 1):
            print('\n', '{0}. [{1}] {2}'.format(number, request_count,request), end=' ')
        print('\n... and {0} more unique requests'.format(str(request_total)), end=' ')
        print()

    def print_ip(self, ip_logs, start_time, end_time, ip_no, request_no, opts):
        print()
        self.display_time_range(start_time, end_time, opts, ip_no,"ip's")
        ip_logs = sorted(list(ip_logs.items()), reverse=True)
        if not opts.ipmatch:
            ip_logs = ip_logs[:ip_no]
        for number, (ip, ip_values) in enumerate(ip_logs, 1):
            ip = ip.replace(',', '')
            request_count = len(ip_values['get_post']) - request_no
            request_total = request_count if request_count > 0 else 0
            abuseip = self.abuseipdb(ip)
            geo_information = ('' if opts.nogeo else "| [Country: {0} ({1})] [ISP: {2}] ""[Hostname: {3}]".format(*self.ip_api(ip)))
            print('\n', '{0}. [{1}] {2} {3} {4}'.format(number, ip_values['count'],ip,abuseip,geo_information))
            print(''.join(
                ['[{1:d}] {0}\n'.format(*kv) for kv in
                ip_values['get_post'].most_common()[:request_no]]), end=' ')
            print('... and {0} more unique requests'.format(str(request_total), end=' '))
            self.print_date_logs(ip_values['date'], start_time, end_time)

    def print_request(self, request_logs, start_time, end_time, ip_no,request_no, opts):
        print()
        self.display_time_range(start_time, end_time, opts, request_no,'request(s)')
        request_logs = sorted(request_logs.items(), key=lambda x: x[1]['count'], reverse=True)
        if not opts.rmatch:
            request_logs = request_logs[:request_no]
        for number, (request, request_values) in enumerate(request_logs, 1):
            ip_count = len(request_values['ip']) - ip_no
            ip_total = ip_count if ip_count > 0 else 0
            print('\n---------------------------------')
            print('\n', '{0}. [{1}] {2}'.format(number,request_values['count'],request))
            for ip, ip_values in request_values['ip'].most_common()[
                    :ip_no]:
                geo_information = ('' if opts.nogeo else "| [Country: {0} ({1})] ""[ISP: {2}] [Hostname: {3}]".format(*self.ip_api(ip)))
                print('[{0}] {1} {2}'.format(ip_values, ip,geo_information))
            print('... and {0} more unique ip\'s'.format(str(ip_total), end=' '))
            self.print_date_logs(request_values['date'], start_time, end_time)

    def display_time_range(self, start_time, end_time, opts, arg_no=None,arg_type=None, short_version=False):
        if opts.min:
            arg_time = " (Last {0} minutes)".format(str(opts.min))
        elif opts.hour:
            arg_time = " (Last {0} hour)".format(str(opts.hour))
        elif opts.day:
            arg_time = " (Last {0} day)".format(str(opts.day))
        else:
            arg_time = ''
        if start_time.date() == end_time.date():
            time_range = ("{0} ({1} - {2})".format(
                start_time.strftime('%d/%b/%Y'),
                start_time.strftime('%H:%M'),
                end_time.strftime('%H:%M')))
        else:
            time_range = ("{0} - {1}".format(
                start_time.strftime('%d/%b/%Y %H:%M:%S'),
                end_time.strftime('%d/%b/%Y %H:%M:%S')))
        if short_version:
            return time_range + arg_time
        if opts.ip or opts.request or opts.compact:
            print(("=== Top {0} {1} between {2}{3} ===".format(
                arg_no, arg_type, str(time_range),
                arg_time)))
        else:  # ipmatch or rmatch
            ip_or_req = ', '.join(x for x in self.cmd_args['args'])
            print(("=== Matching {0} ({1}) between {2}{3} ===".format(arg_type, ip_or_req, str(time_range),arg_time)))

    def reverse_ip(self, ip):
        return '.'.join(reversed(ip.split('.')))

    def fraudguard(self, ip):
        username = 'yJngGQPPxOPZzJyi'
        password = 'wmazt6ISmLLoKIbI'
        url = 'https://api.fraudguard.io/ip/{0}'.format(self.reverse_ip(ip))
        req = urllib.request.Request(url)
        credentials = ('%s:%s' % (username, password))
        encoded_credentials = base64.b64encode(credentials.encode('ascii'))
        req.add_header('Authorization', 'Basic %s' % encoded_credentials.decode("ascii"))
        try:
            content = urllib.request.urlopen(req).read()
            decoded_response = json.loads(content)
            threat = decoded_response.get('threat')
            if threat:
                return threat
            else:
                return None
        except urllib.error.HTTPError as e:
            print("HTTPError:", e)
        except Exception as e:
            print("Unexpected error:", e)

    def abuseipdb(self, ip):
        update_appstats("abuseipdb")
        ips_procesadas = set()
        if ip not in ips_procesadas:
            url = 'https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress={0}'.format(ip)
            req = urllib.request.Request(url)
            req.add_header('Accept', 'application/json')
            req.add_header('Key', '71ae2fb1686642f2e82f413bd8c13622f4e5a51b765058e0913aaba3d68955a71226e9bdd7cd6423')
            content = None
            try:
                content = urllib.request.urlopen(req, timeout=15).read()
                ips_procesadas.add(ip)
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    message = "429 (TMR) "
                    return message
                else:
                    message = "HTTPError caught when trying to access AbuseIPDB. Skipping this IP."
                    return message
            except urllib.error.URLError:
                message = "URLError caught when trying to access AbuseIPDB. Skipping this IP."
                return message
            except Exception as e:
                message = (f"An error occurred when trying to access AbuseIPDB: {e}. Skipping this IP.")
                return message
            if content is not None:
                try:
                    decodedResponse = json.loads(content)
                    if decodedResponse['data']['totalReports'] == 0:
                        return ""
                    elif ip == 'localhost' or ip == '127.0.0.1':
                        return ""
                    else:
                        return "REPORTED"
                except KeyError:
                    message = (f"An error occurred when trying to decode JSON response: {e}. Skipping this IP.")
                    return message
                except Exception as e:
                    message = (f"An error occurred when processing the response: {e}. Skipping this IP.")
                    return message
            else:
                message = "No content received from AbuseIPDB. Skipping this IP."
                return message

    def ip_api(self, ip):
        ips_procesadas = set()
        if ip not in ips_procesadas:
            update_appstats("ip_api")
            url = 'http://ip-api.com/json/{0}'.format(ip)
            result = urllib.request.urlopen(url, timeout=15)
            ip_data = json.loads(result.read())
            if 'message' in ip_data:
                ip_country = ip_data['message']
                ip_isp = ip_data['message']
                ip_city = ip_data['message']
            else:
                try:
                    ip_country = ip_data['country']
                except ValueError:
                    ip_country = 'Unknown'
                try:
                    ip_isp = ip_data['isp']
                except ValueError:
                    ip_isp = 'Unknown'
                try:
                    ip_city = ip_data['city']
                except ValueError:
                    ip_city = 'Unknown'
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except socket.error:
                hostname = 'Unknown'
            time.sleep(0.5)
            ips_procesadas.add(ip)
            return ip_country, ip_city, ip_isp, hostname

    def general_info(self, opts):
        print()
        print(Title.general_info)
        print()
        httpd_log_dir = (" ({0})".format(self.data['httpd_extra_info']) if 'httpd_extra_info' in self.data else "")
        print("✄ Webserver: {0}{1}".format(self.data["httpd_type"], httpd_log_dir))
        if 'ten_min_enable' not in self.data:
            print ("✄ Ten minute interval hit count has been disabled (this "
                   "occurs when time range is 6 hours or longer). You can "
                   "manually enable/disable it with '--ten on/off' option")
        if opts.filter:
            print(("✄ You have used the --filter {0} command, note that any "
                   "hit count numbers below are strictly based on the filter "
                   "matches".format(opts.filter)))
        if 'geo_limit' in self.data:
            print(("✄ Your chosen number of ip's ({0}) has been reduced "
                  "to 30. This is to respect api limits. You can use "
                  "'--nogeo' option without "
                  "limitations".format(str(self.data['geo_limit']))))
        if 'default_arg' in self.cmd_args:
            print(("✄ Default options detected. The follow "
                  "options have been "
                  "assumed '{0}'".format(self.cmd_args['default_arg'])))
        print()

    def print_select(self, print_stuff):
        log_len = len(self.data['logs'])
        num_list = list(range(1, log_len + 1))
        get_logs = list(self.data['logs'].keys())
        log_num = dict(list(zip(get_logs, num_list)))
        print()
        print(Title.log_info)
        print_stuff.print_logs_info()
        print()
        print()
        print(Title.log_result)
        for n, (log_file, size) in enumerate(iter(dict.items(self.data['logs'])), 1):
            log = [log_file]
            ip_req_count, date_count = (
                AnalyseLogs(self.cmd_args, self.data).get_data_from_logs(log))
            logs_data = (ip_req_count, date_count)
            print(Title.line)
            print()
            print(("{0}. Checking log file {1}/{2}... {3} ({4})".format('(' + str(log_num[log_file]) + ')',n, self.data['log_count'], log_file, size)), end=' ')
            print()
            if None in self.data['time_period'] or not ip_req_count:
                print()
                print("TOTAL HIT COUNT: [{0}]".format('0'))
                print(("\nThere was no matching records found between "
                       "{0} - {1}.\n".format(self.data['time_period'][0]
                                             .strftime('%d/%b/%Y %H:%M:%S'),
                                             self.data['time_period'][1]
                                             .strftime('%d/%b/%Y %H:%M:%S'))))
            else:
                print_stuff.print_data(logs_data)
                ip_req_count.clear()
                if not (self.cmd_args['opts'].ipmatch or
                        self.cmd_args['opts'].rmatch):
                    date_count.clear()
            del self.data['time_period'][-2:]
        print()
        print(Title.line)
        print()
        print_stuff.print_log_count(log_num)
        print()

def print_main_header():
    update_appstats("print_main_header")
    print()
    print(Title.traffic_analyser)
    print()
    print('Version: {0}'.format(VERSION))
    print('See changelog here: {0}'.format('https://github.rackspace.com/albe8057/traffic_analyser.py/blob/master/CHANGELOG.md'))
    print('Report bugs/issues to: {0}'.format('https://github.rackspace.com/albe8057/traffic_analyser.py'))
    print()

class Counter(dict):

    def __init__(self, iterable=None, **kwds):
        self.update(iterable, **kwds)

    def __missing__(self, key):
        return 0

    def most_common(self, n=None):
        if n is None:
            return sorted(iter(dict.items(self)), key=itemgetter(1), reverse=True)
        return nlargest(n, iter(dict.items(self)), key=itemgetter(1))

    def elements(self):
        for elem, count in iter(dict.items(self)):
            for _ in repeat(None, count):
                yield elem

    @classmethod
    def fromkeys(cls, iterable, v=None):
        raise NotImplementedError(
            'Counter.fromkeys() is undefined.  Use Counter(iterable) instead.')

    def update(self, iterable=None, **kwds):
        if iterable is not None:
            if hasattr(iterable, '__iter__'):
                if self:
                    self_get = self.get
                    for elem, count in iter(dict.items(iterable)):
                        self[elem] = self_get(elem, 0) + count
                else:
                    # fast path when counter is empty
                    dict.update(self, iterable)
            else:
                self_get = self.get
                for elem in iterable:
                    self[elem] = self_get(elem, 0) + 1
        if kwds:
            self.update(kwds)

    def copy(self):
        return Counter(self)

    def __delitem__(self, elem):
        if elem in self:
            dict.__delitem__(self, elem)

    def __repr__(self):
        if not self:
            return '%s()' % self.__class__.__name__
        items = ', '.join(map('%r: %r'.__mod__, self.most_common()))
        return '%s({%s})' % (self.__class__.__name__, items)

    def __add__(self, other):
        if not isinstance(other, Counter):
            return NotImplemented
        result = Counter()
        for elem in set(self) | set(other):
            newcount = self[elem] + other[elem]
            if newcount > 0:
                result[elem] = newcount
        return result

    def __sub__(self, other):
        if not isinstance(other, Counter):
            return NotImplemented
        result = Counter()
        for elem in set(self) | set(other):
            newcount = self[elem] - other[elem]
            if newcount > 0:
                result[elem] = newcount
        return result

    def __or__(self, other):
        if not isinstance(other, Counter):
            return NotImplemented
        _max = max
        result = Counter()
        for elem in set(self) | set(other):
            newcount = _max(self[elem], other[elem])
            if newcount > 0:
                result[elem] = newcount
        return result

    def __and__(self, other):
        if not isinstance(other, Counter):
            return NotImplemented
        _min = min
        result = Counter()
        if len(self) < len(other):
            self, other = other, self
        for elem in filter(self.__contains__, other):
            newcount = _min(self[elem], other[elem])
            if newcount > 0:
                result[elem] = newcount
        return result

def main():
    update_appstats("main")
    print_main_header()
    cmd_args = CmdArgs().main_args()
    data = GetData(cmd_args).control_flow()
    print_stuff = PrintData(cmd_args, data)
    print_stuff.general_info(cmd_args['opts'])
    if cmd_args['opts'].select or 'cycle_all' in cmd_args:
        print_stuff.print_select(print_stuff)
        update_appstats("print_select")
    else:
        print()
        print(Title.log_info)
        print()
        logs_data = AnalyseLogs(cmd_args, data).grab_log_data()
        print()
        print_stuff.print_logs_info()
        print()
        print()
        print(Title.log_result)
        print_stuff.print_data(logs_data)
        update_appstats("print_data")
    sys.stdout.flush()
    sys.stdout.close()
    sys.stderr.close()

if __name__ == "__main__":
    main()
